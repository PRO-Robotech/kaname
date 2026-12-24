// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type memberAttempt struct {
	*accountMemberOperation
	user              string
	w                 *authorityWriteTx
	invite            *inviteMutationFacade
	proof             *commandAuthorityWindow
	issuanceExpiresAt *time.Time
}

// Reuse the writer's actual barrier. A plain writer has the exclusive
// compatibility lock. A signed identity writer entered through GLOBAL.
// Do not acquire another fence or override the signed decision clock.
func (c *accountMemberOperation) attempt(writer kaname.InviteMutationEffects, user string) (*memberAttempt, error) {
	a := &memberAttempt{accountMemberOperation: c, user: user}
	var tx *writeTx
	var budget *relverdict.AdministrativeReadBudget
	switch w := writer.(type) {
	case *writeTx:
		if c.kind == inviteMember {
			return nil, kaname.ErrSourceUnconfirmed
		}
		tx = w
	case *identityLifecycleWriteTx:
		if c.kind != removeMember || w == nil || w.authorityWriteTx == nil || w.closed {
			return nil, kaname.ErrSourceUnconfirmed
		}
		tx = w.writeTx
	case *inviteMutationFacade:
		parent, ok := w.InviteMutationEffects.(*authorityWriteTx)
		if !ok || parent == nil || parent.closed || c.kind != inviteMember || string(w.intent.CandidateUserID) != c.target ||
			string(w.intent.ProjectID) != c.project || string(w.intent.AccountID) != c.account || string(w.identity.recipient) != user ||
			string(w.intent.Actor.Type) != c.actor.Type || string(w.intent.Actor.ID) != c.actor.ID {
			return nil, kaname.ErrSourceUnconfirmed
		}
		a.invite = w
		tx = parent.writeTx
		budget = parent.producerBudget
		if parent.nativeRead != nil {
			budget = parent.nativeRead.budget
		}
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	if tx == nil || tx.tx == nil || tx.accountAdmission == nil || tx.accountAdmission.mode != kaname.AuthorityFenceGlobal {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if budget == nil {
		budget = &relverdict.AdministrativeReadBudget{}
	}
	// Point locks, generations, two login and clock checks, publication
	// confirmations and the terminal write share the attempt's read budget.
	if err := chargeNativePolicyBudget(budget, 96, 96); err != nil {
		return nil, err
	}
	a.w = &authorityWriteTx{writeTx: tx, fence: *tx.accountAdmission, producerBudget: budget}
	return a, nil
}

func (a *memberAttempt) hold(ctx context.Context) error {
	tx := a.w.tx
	var ok bool
	err := tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operations o
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id AND a.issued_at=o.created_at
 JOIN kaname.operation_live_target('iam.account',$6) t
   ON t.generation=a.target_generation AND t.account_generation=a.account_generation
 JOIN ONLY kaname.accounts owner ON owner.id=t.account_id
 JOIN kaname.active_account_ids active ON active.account_id=owner.id
 WHERE o.id=$1 AND NOT o.done AND o.principal_type=$2 AND o.principal_id=$3
   AND o.metadata_type=$4 AND o.metadata_data=$5 AND o.error_code IS NULL AND o.response_type IS NULL
   AND a.principal_type=$2 AND a.principal_id=$3 AND a.metadata_type=$4
   AND a.target_type='iam.account' AND a.target_id=$6 AND a.account_id=$6 AND NOT a.proposed AND NOT a.mirror
 FOR UPDATE OF o NOWAIT FOR SHARE OF a,owner NOWAIT`,
		a.id, a.actor.Type, a.actor.ID, a.typ, a.raw, a.account).Scan(&ok)
	if err == nil {
		err = a.login.hold(ctx, tx, a.id, a.actor.ID, a.account)
	}
	if err == nil && a.actor.Type == "user" {
		_, err = tx.Exec(ctx, `SELECT FROM ONLY kaname.user_login_methods
 WHERE user_id=$1 AND kind='totp' AND state='active' FOR SHARE NOWAIT`, a.actor.ID)
	}
	if err == nil && a.actor.Type == "service_account" {
		err = tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.service_accounts WHERE id=$1 AND enabled FOR SHARE NOWAIT`, a.actor.ID).Scan(&ok)
	}
	if err == nil && a.kind != inviteMember {
		_, err = tx.Exec(ctx, `SELECT FROM ONLY kaname.users WHERE id=$1 FOR UPDATE NOWAIT`, a.user)
		if err == nil {
			_, err = tx.Exec(ctx, `SELECT FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2 FOR UPDATE NOWAIT`, a.user, a.account)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return iamerr.ErrFailedPrecondition
	}
	var db *pgconn.PgError
	if errors.As(err, &db) && db.Code == "55P03" {
		return iamerr.ErrAborted
	}
	if err != nil {
		return err
	}
	// A new statement observes the state after all waits. The invite
	// runner has already protected its project and selected the recipient.
	now, err := a.witness(ctx, tx)
	if err != nil {
		return err
	}
	if now != a.initial {
		return iamerr.ErrFailedPrecondition
	}
	if a.login.issuance != "" {
		// The login hold verified the SID/family binding and locks the
		// session, issuance, family and revocation coordinates until commit.
		issued, found, err := issuanceOf(ctx, tx, a.login.issuance)
		if err != nil {
			return err
		}
		if !found || !issued.current || issued.familyRevoked {
			return authzguard.PermissionDenied()
		}
		a.issuanceExpiresAt = &issued.expiresAt
	}
	return nil
}

// Capture the original authority before any effect. A later successful
// recheck cannot extend this interval, including on self-removal.
func (a *memberAttempt) holdWindow(ctx context.Context) error {
	p := a.proof
	if p == nil || p.writer == nil || !p.belongsTo(p.writer) || p.writer.writeTx != a.w.writeTx {
		return kaname.ErrSourceUnconfirmed
	}
	var limit *time.Time
	if a.kind == resendMember {
		// The user and membership have been locked by hold. Keep the
		// original invitation deadline even if processing is delayed.
		err := a.w.tx.QueryRow(ctx, `SELECT u.invite_expires_at
 FROM ONLY kaname.users u JOIN ONLY kaname.memberships m ON m.user_id=u.id
 WHERE u.id=$1 AND m.account_id=$2 AND u.invite_status='PENDING' AND m.state='PENDING'`,
			a.user, a.account).Scan(&limit)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && limit != nil && !limit.After(p.at) {
			return iamerr.ErrFailedPrecondition
		}
		if err != nil {
			return err
		}
	}
	if err := setOperationStanding(ctx, a.w.tx, a.login.standing); err != nil {
		return err
	}
	actor := domain.Subject{Type: domain.SubjectType(a.actor.Type), ID: domain.SubjectID(a.actor.ID)}
	return holdAccountCommandWindow(ctx, p.writer, a.id, actor, a.login, a.account, a.account, limit)
}

func (a *memberAttempt) authorize(ctx context.Context, final bool) error {
	tx := a.w.tx
	if a.contract != nil {
		if err := a.contract.profile.ConfirmPublication(ctx, tx); err != nil {
			return err
		}
	}
	selfChange := final && a.actor.Type == "user" && a.actor.ID == a.user && a.kind != resendMember
	if !selfChange {
		if err := a.login.check(ctx, tx, a.id, a.actor.ID, a.account); err != nil {
			return err
		}
	}
	var at time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return err
	}
	a.w.fence.decisionAt = at
	// An invite's prepared decision already covers the full grant and the
	// original actor before any new membership exists. Self-removal similarly
	// has to use its pre-image because the action removes the actor's pair.
	if a.kind != inviteMember && !selfChange {
		actor := domain.Subject{Type: domain.SubjectType(a.actor.Type), ID: domain.SubjectID(a.actor.ID)}
		a.w.startAuthorityWindow(actor)
		relation := "editor"
		if a.kind == removeMember {
			relation = "member_remover"
		}
		checker := newLiveAdministrativeChecker(a.w, a.bundle)
		allowed, err := checker.Check(ctx, a.actor.Type+":"+a.actor.ID, relation, "account:"+a.account)
		if err != nil {
			return err
		}
		if !allowed {
			return authzguard.PermissionDenied()
		}
		if err = a.w.commandWindow.seal(a.w, actor); err != nil {
			return err
		}
		a.proof = a.w.commandWindow
	}
	if final || a.actor.Type == "service_account" {
		return nil
	}
	return a.freshLogin(ctx)
}

// The original login and its revocation coordinates are locked. Check time
// again after any wait for mail quota. An initial high-assurance login or
// a specific successful step-up supplies the bounded proof. A bearer
// rotation or profile edit must not reset any of these clocks.
const memberLoginSQL = `WITH moment AS MATERIALIZED (SELECT clock_timestamp() AS ts),
 eligible AS MATERIALIZED (
 SELECT ts, ($4::text='service_account' OR ($4::text='user' AND EXISTS (
 SELECT FROM ONLY kaname.human_sessions s
 JOIN ONLY kaname.users u ON u.id=$1 AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL
 WHERE s.id=$2 AND s.user_id=$1 AND s.ended_at IS NULL AND s.expires_at>ts
 AND s.assurance_level IN ('2','3')
 AND NOT EXISTS (SELECT FROM ONLY kaname.user_token_revocations r
                 WHERE r.user_id=s.user_id AND r.revoke_before>=s.authenticated_at)
 AND (('webauthn'=ANY(s.presented_methods)
       AND s.webauthn_verified_at >= s.authenticated_at
       AND s.webauthn_verified_at BETWEEN ts-interval '300 seconds' AND ts)
      OR (s.presented_methods @> ARRAY['password','lookup_secret']
          AND s.lookup_secret_verified_at >= s.authenticated_at
          AND s.lookup_secret_verified_at BETWEEN ts-interval '300 seconds' AND ts)
      OR (s.second_factor_verified_at IS NULL
          AND s.presented_methods @> ARRAY['password','totp']
          AND s.login_totp_verified_at = s.authenticated_at
          AND s.login_totp_verified_at BETWEEN ts-interval '300 seconds' AND ts
          AND EXISTS (SELECT FROM ONLY kaname.user_login_methods m
                      WHERE m.user_id=s.user_id AND m.kind='totp' AND m.state='active'))
      OR kaname.account_access_factor_current($1,$2,ts))
 AND ($3::timestamptz IS NULL OR $3>ts)))) AS fresh
 FROM moment) `

func (a *memberAttempt) freshLogin(ctx context.Context) error {
	var fresh bool
	err := a.w.tx.QueryRow(ctx, memberLoginSQL+`SELECT fresh FROM eligible`,
		a.actor.ID, a.login.session, a.issuanceExpiresAt, a.actor.Type).Scan(&fresh)
	if err != nil {
		return err
	}
	if !fresh {
		return authzguard.PermissionDenied()
	}
	return nil
}
