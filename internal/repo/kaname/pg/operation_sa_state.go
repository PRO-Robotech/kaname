// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Only Disable may use the ordinary GLOBAL withdrawal path. Enable always
// requires the signed writer and its complete restoration proof.
type serviceAccountStateCommand struct {
	enabled  bool
	bundle   *granteffect.Bundle
	contract *FullWriterContract
}

func (s *serviceAccountStateCommand) admit(ctx context.Context, r *OperationRepo, op operations.Operation, actor operations.Principal, login *operationExecutionLogin) error {
	if _, err := authzguard.RequirePublicPrincipalACR(ctx, "2"); err != nil {
		return err
	}
	if !s.enabled && r.membershipAuthority != nil {
		var err error
		s.bundle, s.contract, err = r.membershipAuthority(ctx)
		if err != nil {
			return err
		}
		if s.bundle == nil || s.bundle.Validate() != nil ||
			s.contract != nil && !(&Repository{master: r.pool, fullContract: s.contract}).fullContractMatches(s.bundle) {
			return kaname.ErrSemanticIdentityUnavailable
		}
	}
	return r.createBound(ctx, op, actor, false, login, func(ctx context.Context, tx pgx.Tx) error {
		switch actor.Type {
		case "service_account":
			if login.standing != "" && login.session == "" {
				return nil
			}
		case "user":
			if login.session != "" && login.standing == "" {
				active, err := holdActiveLoginTOTP(ctx, tx, domain.UserID(actor.ID))
				if err != nil {
					return err
				}
				var fresh bool
				err = tx.QueryRow(ctx, memberLoginSQL+"SELECT fresh FROM eligible",
					actor.ID, login.session, nil, actor.Type, active).Scan(&fresh)
				if err != nil {
					return err
				}
				if fresh {
					return nil
				}
			}
		}
		return authzguard.PermissionDenied()
	})
}

func (s *serviceAccountStateCommand) hold(ctx context.Context, writer kaname.Writer, id string, actor operations.Principal, login operationExecutionLogin, saID, account string) error {
	subject := domain.Subject{Type: domain.SubjectType(actor.Type), ID: domain.SubjectID(actor.ID)}
	var w *authorityWriteTx
	switch t := writer.(type) {
	case *serviceAccountStateWriteTx:
		if t.request.id != saID || t.request.enabled != s.enabled || t.used {
			return kaname.ErrSourceUnconfirmed
		}
		w = t.authorityWriteTx
	case *writeTx:
		if s.enabled || t == nil || t.tx == nil || t.accountAdmission == nil ||
			t.accountAdmission.mode != kaname.AuthorityFenceGlobal || s.bundle == nil {
			return kaname.ErrSourceUnconfirmed
		}
		w = &authorityWriteTx{writeTx: t, fence: *t.accountAdmission, producerBudget: &relverdict.AdministrativeReadBudget{}}
		if err := chargeNativePolicyBudget(w.producerBudget, 64, 64); err != nil {
			return err
		}
		if err := s.withdrawal(ctx, w, subject, saID, account); err != nil {
			return err
		}
	default:
		return kaname.ErrSourceUnconfirmed
	}
	err := holdAccountCommandWindow(ctx, w, id, subject, login, saID, account, nil)
	if err != nil || !s.enabled {
		return err
	}
	// Only disclose a stale revision after the original login is held.
	// The signed writer has already locked this account and policy key.
	if err := chargeNativePolicyBudget(w.producerBudget, 3, 3); err != nil {
		return err
	}
	return checkServiceAccountEpoch(ctx, w.tx, id, saID)
}

func (s *serviceAccountStateCommand) withdrawal(ctx context.Context, w *authorityWriteTx, actor domain.Subject, id, account string) error {
	var found bool
	err := w.tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.service_accounts
 WHERE id=$1 AND account_id=$2 FOR UPDATE NOWAIT`, id, account).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return iamerr.ErrFailedPrecondition
	}
	// Match the normal cutoff order, including a missing cutoff row. Never
	// take its advisory lock before the relation needed by the INSERT.
	if err == nil {
		_, err = w.tx.Exec(ctx, "LOCK TABLE ONLY kaname.minted_token_revocations IN ROW EXCLUSIVE MODE NOWAIT")
	}
	if err == nil {
		var locked bool
		err = w.tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(1262569302,hashtext($1))", id).Scan(&locked)
		if err == nil && !locked {
			return iamerr.ErrAborted
		}
	}
	if err == nil {
		_, err = w.tx.Exec(ctx, "SELECT FROM ONLY kaname.minted_token_revocations WHERE subject=$1 FOR UPDATE NOWAIT", id)
	}
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "55P03" {
		return iamerr.ErrAborted
	}
	if err != nil {
		return err
	}
	if s.contract != nil {
		if err = s.contract.profile.ConfirmPublication(ctx, w.tx); err != nil {
			return err
		}
	}
	if err = w.tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&w.fence.decisionAt); err != nil {
		return err
	}
	w.startAuthorityWindow(actor)
	allowed, err := newLiveAdministrativeChecker(w, s.bundle).Check(ctx, subjectPolicyKey(actor), "v_update", "iam_service_account:"+id)
	if err != nil {
		return err
	}
	if !allowed {
		return authzguard.PermissionDenied()
	}
	return w.commandWindow.seal(w, actor)
}

// A successful membership or service account command must carry its own
// pre-effect proof through COMMIT. A pending invitation can expire earlier
// than the actor's permission. Never let it extend the permission interval.
func holdAccountCommandWindow(ctx context.Context, w *authorityWriteTx, id string, subject domain.Subject,
	login operationExecutionLogin, target, account string, limit *time.Time) error {
	window := w.commandWindow
	if !window.belongsTo(w) || window.actor != subject {
		return kaname.ErrSourceUnconfirmed
	}
	// The receipt and final operation, source of assurance, account,
	// credential and cutoff locks, generations and the two clock checks.
	if err := chargeNativePolicyBudget(w.producerBudget, 40, 40); err != nil {
		return err
	}
	// The trigger confirms the held session or standing identity on OLD.
	// Store only the interval on the receipt. No session reference survives
	// the transaction. Self-disable invalidates the caller's own credential.
	if _, err := w.tx.Exec(ctx, `SELECT set_config('kaname.operation_sa_login',
 jsonb_build_array($1::text,$2::text)::text,true)`, login.session, login.issuance); err != nil {
		return err
	}
	until := window.until
	if limit != nil && (until == nil || limit.Before(*until)) {
		until = limit
	}
	var held bool
	err := w.tx.QueryRow(ctx, `UPDATE ONLY kaname.operation_admissions
 SET sa_window=jsonb_build_object('at',$2::timestamptz,'until',$3::timestamptz,'unbounded',$3::timestamptz IS NULL)
 WHERE operation_id=$1 AND sa_window IS NULL AND target_id=$4 AND account_id=$5
 RETURNING (sa_window->>'xid')::xid8=pg_current_xact_id()`, id, window.at, until, target, account).Scan(&held)
	var failure *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows), err == nil && !held:
		return kaname.ErrSourceUnconfirmed
	case errors.As(err, &failure) && failure.Code == "55P03":
		return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
	case errors.As(err, &failure) && failure.Code == "42501" && failure.ConstraintName == "operation_sa_login":
		return authzguard.PermissionDenied()
	}
	return err
}
