// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// MembershipAuthority resolves the admitted model before the worker starts.
// A published process must supply the contract of the original request pin.
type MembershipAuthority func(context.Context) (*granteffect.Bundle, *FullWriterContract, error)

// WithMembershipAuthority is called during startup before serving requests.
func (r *OperationRepo) WithMembershipAuthority(resolve MembershipAuthority) {
	r.membershipAuthority = resolve
}

type accountMemberOperationKind int

const (
	inviteMember accountMemberOperationKind = iota + 1
	resendMember
	removeMember
)

type accountMemberOperation struct {
	id, typ, account, target, project string
	raw                               []byte
	kind                              accountMemberOperationKind
	actor                             operations.Principal
	login                             operationExecutionLogin
	bundle                            *granteffect.Bundle
	contract                          *FullWriterContract
	initial                           memberWitness
}

type memberWitness struct {
	person, pair, project string
	present               bool
}

// The membership ID can be reused after removal. Capture both incarnations
// in the admission transaction. PENDING pairs have an incarnation too.
func (c *accountMemberOperation) witness(ctx context.Context, tx pgx.Tx) (memberWitness, error) {
	var result memberWitness
	if c.kind == inviteMember {
		if c.project == "" {
			return result, nil
		}
		err := tx.QueryRow(ctx, `SELECT generation::text FROM kaname.operation_live_target('iam.project',$1)
 WHERE account_id=$2 AND project_id=$1`, c.project, c.account).Scan(&result.project)
		if errors.Is(err, pgx.ErrNoRows) {
			return result, iamerr.ErrFailedPrecondition
		}
		return result, err
	}
	err := tx.QueryRow(ctx, `SELECT
 COALESCE((SELECT generation::text FROM kaname.operation_live_target('iam.user',$1)),''),
 kaname.operation_membership_stamp($2,$1),
 EXISTS (SELECT FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2)`,
		c.target, c.account).Scan(&result.person, &result.pair, &result.present)
	if err != nil {
		return result, err
	}
	if result.present && result.person == "" {
		return result, kaname.ErrSourceUnconfirmed
	}
	return result, nil
}

// AdmitMembershipChange binds the account command to the admitted session
// and the target identities. No bearer is retained or persisted.
func (r *OperationRepo) AdmitMembershipChange(ctx context.Context, op operations.Operation, project domain.ProjectID) (kaname.MembershipChange, error) {
	actor, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return nil, err
	}
	if op.Metadata == nil || r.membershipAuthority == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if op.Principal != (operations.Principal{}) && (actor.Type != op.Principal.Type || actor.ID != op.Principal.ID) {
		return nil, authzguard.PermissionDenied()
	}
	c := &accountMemberOperation{id: op.ID, typ: op.Metadata.TypeUrl, raw: append([]byte(nil), op.Metadata.Value...), actor: actor, project: string(project)}
	msg, err := op.Metadata.UnmarshalNew()
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	switch v := msg.(type) {
	case *iamv1.CreateMembershipMetadata:
		c.kind, c.target, c.account = inviteMember, v.UserId, v.AccountId
	case *iamv1.ResendInviteMetadata:
		c.kind, c.target, c.account = resendMember, v.UserId, v.AccountId
	case *iamv1.RemoveUserFromAccountMetadata:
		c.kind, c.target, c.account = removeMember, v.UserId, v.AccountId
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	if c.target == "" || c.account == "" || (c.kind != inviteMember && project != "") {
		return nil, kaname.ErrSourceUnconfirmed
	}
	c.bundle, c.contract, err = r.membershipAuthority(ctx)
	if err != nil {
		return nil, err
	}
	if c.bundle.Validate() != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if c.contract != nil && !(&Repository{master: r.pool, fullContract: c.contract}).fullContractMatches(c.bundle) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	c.login.resource = actor.Type == "service_account"
	err = r.createBound(ctx, op, actor, false, &c.login, func(ctx context.Context, tx pgx.Tx) error {
		human := actor.Type == "user" && c.login.session != "" && c.login.standing == ""
		machine := actor.Type == "service_account" && c.login.session == "" && c.login.standing != ""
		if !human && !machine {
			return authzguard.PermissionDenied()
		}
		initial, err := c.witness(ctx, tx)
		if err != nil {
			return err
		}
		if c.kind == resendMember && !initial.present {
			return iamerr.ErrNotFound
		}
		c.initial = initial
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *accountMemberOperation) Begin(ctx context.Context, w kaname.InviteMutationEffects, user domain.UserID, owner domain.AccountID) (kaname.FinishResourceChange, error) {
	actor, ok := operations.PrincipalFromContextOK(ctx)
	if !ok || actor.ID != c.actor.ID || actor.Type != c.actor.Type || string(owner) != c.account || user == "" ||
		(c.kind != inviteMember && string(user) != c.target) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	var attempt *memberAttempt
	if c.kind == inviteMember {
		facade, ok := w.(*inviteMutationFacade)
		if !ok || facade.held == nil || facade.held.accountMemberOperation != c ||
			facade.held.invite != facade || facade.held.user != string(user) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		attempt = facade.held
	} else {
		var err error
		attempt, err = c.attempt(w, string(user))
		if err != nil {
			return nil, err
		}
		if err = attempt.hold(ctx); err != nil {
			return nil, err
		}
	}
	if err := attempt.authorize(ctx, false); err != nil {
		return nil, err
	}
	if err := attempt.holdWindow(ctx); err != nil {
		return nil, err
	}
	if attempt.invite != nil {
		// The runner can emit a reconcile record after its callback. Write
		// the result only once every other effect has succeeded.
		if attempt.invite.completeChange != nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		var saved *anypb.Any
		attempt.invite.completeChange = func(ctx context.Context) error { return attempt.finish(ctx, saved) }
		return func(_ context.Context, reply *anypb.Any) error {
			if saved != nil || reply == nil {
				return kaname.ErrSourceUnconfirmed
			}
			saved = reply
			return nil
		}, nil
	}
	return attempt.finish, nil
}

func (a *memberAttempt) finish(ctx context.Context, reply *anypb.Any) error {
	if reply == nil {
		return kaname.ErrSourceUnconfirmed
	}
	m, err := reply.UnmarshalNew()
	if err != nil {
		return kaname.ErrSourceUnconfirmed
	}
	switch v := m.(type) {
	case *iamv1.Membership:
		if a.kind != inviteMember || v.AccountId != a.account || v.UserId != a.user || v.Id == "" {
			return kaname.ErrSourceUnconfirmed
		}
	case *iamv1.User:
		if a.kind != resendMember || v.Id != a.user {
			return kaname.ErrSourceUnconfirmed
		}
	case *emptypb.Empty:
		if a.kind != removeMember {
			return kaname.ErrSourceUnconfirmed
		}
	default:
		return kaname.ErrSourceUnconfirmed
	}
	if err = a.authorize(ctx, true); err != nil {
		return err
	}
	p := a.proof
	if p == nil || !p.sealed || p.writer.commandWindow != p || p.writer.writeTx != a.w.writeTx || p.writer.closed ||
		string(p.actor.Type) != a.actor.Type || string(p.actor.ID) != a.actor.ID {
		return kaname.ErrSourceUnconfirmed
	}
	// No post-image can enlarge the proof. If an authority source expired
	// during the write, roll the entire attempt back and re-evaluate it.
	var fresh, targetLive, stored bool
	err = a.w.tx.QueryRow(ctx, memberLoginSQL+`, decision AS MATERIALIZED (
 SELECT ts, fresh, (NOT $11::boolean OR EXISTS (
  SELECT FROM ONLY kaname.users u
  JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=$13
  WHERE u.id=$12 AND u.invite_status='PENDING' AND m.state='PENDING'
    AND (u.invite_expires_at IS NULL OR u.invite_expires_at>eligible.ts)
 )) AS target_live FROM eligible
 ), stored AS (
 UPDATE ONLY kaname.operations SET done=true,modified_at=decision.ts,response_type=$7,response_data=$8
 FROM decision
 WHERE id=$6 AND NOT done AND error_code IS NULL AND response_type IS NULL
   AND decision.fresh AND decision.target_live
   AND EXISTS (SELECT FROM ONLY kaname.operation_admissions a WHERE a.operation_id=$6
       AND (a.sa_window->>'xid')::xid8=pg_current_xact_id()
       AND decision.ts >= (a.sa_window->>'at')::timestamptz
       AND decision.ts < (a.sa_window->>'until')::timestamptz)
   AND decision.ts >= $9::timestamptz AND ($10::timestamptz IS NULL OR decision.ts < $10)
 RETURNING id)
 SELECT fresh, target_live, EXISTS(SELECT FROM stored) FROM decision`,
		a.actor.ID, a.login.session, a.issuanceExpiresAt, a.actor.Type, a.loginTOTPActive,
		a.id, reply.TypeUrl, reply.Value, p.at, p.until,
		a.kind == resendMember, a.user, a.account).Scan(&fresh, &targetLive, &stored)
	if err != nil {
		return err
	}
	if !fresh {
		return authzguard.PermissionDenied()
	}
	if !targetLive {
		return iamerr.ErrFailedPrecondition
	}
	if !stored {
		return iamerr.ErrAborted
	}
	return nil
}
