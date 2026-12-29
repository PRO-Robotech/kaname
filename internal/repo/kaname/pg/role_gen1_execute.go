// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"log/slog"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type roleCreateBindingPopulationChanged struct{ error }

func (e roleCreateBindingPopulationChanged) Unwrap() error { return e.error }

const roleGen1StaleBindingPopulation = "Gen1 role binding population differs from discovery"

// The RR spool is session-local. Each retry owns a fresh connection until
// commit or rollback of the RC transaction, then destroys the spool.
type enrolledRoleAttempt struct {
	conn  *pgxpool.Conn
	tx    pgx.Tx
	stage *roleMutationStage
}

func (a *enrolledRoleAttempt) close() {
	if a.conn != nil {
		if a.stage != nil && a.stage.grant != nil {
			a.stage.grant.source.lifetime.close()
		}
		closeRoleStageConnection(a.conn)
		a.conn = nil
	}
}

func (a *enrolledRoleAttempt) Commit(ctx context.Context) error {
	defer a.close()
	return a.tx.Commit(ctx)
}

func (a *enrolledRoleAttempt) Rollback(ctx context.Context) error {
	if a.conn == nil {
		return pgx.ErrTxClosed
	}
	defer a.close()
	return a.tx.Rollback(ctx)
}

func (e *enrolledRoleMutations) open(ctx context.Context, request kaname.RoleMutationRequest, waitSnapshotWriters bool) (_ *enrolledRoleAttempt, err error) {
	if e == nil || e.policy == nil || e.policy.repo == nil || e.policy.repo.master == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	conn, err := e.policy.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	a := &enrolledRoleAttempt{conn: conn}
	defer func() {
		if err != nil {
			if a.tx != nil {
				err = preparedEntryFailure(err, policyRollback(ctx, a.tx))
			}
			a.close()
		}
	}()
	if waitSnapshotWriters {
		noteRoleCreatePhase(ctx, "wait-snapshot-writers")
		if err = awaitSnapshotWriters(ctx, conn); err != nil {
			return nil, err
		}
	}
	noteRoleCreatePhase(ctx, "open-discovery")
	a.tx, err = conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, err
	}
	noteRoleCreatePhase(ctx, "discover-sources")
	a.stage, err = e.discover(ctx, a.tx, request, grantpolicy.Actor(ctx))
	if err != nil {
		return nil, err
	}
	noteRoleCreatePhase(ctx, "commit-discovery")
	if err = a.tx.Commit(ctx); err != nil {
		return nil, err
	}
	noteRoleCreatePhase(ctx, "open-writer")
	a.tx, err = conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	return a, nil
}

// The actor comes from the authenticated context. The request and the
// decision clock used to consume the program come from this very attempt.
func (e *enrolledRoleMutations) execute(ctx context.Context, req kaname.RoleMutationRequest) (domain.Role, error) {
	var out domain.Role
	var trace *preparedAttemptTrace
	if req.Create && slog.Default().Enabled(ctx, slog.LevelWarn) {
		trace = &preparedAttemptTrace{message: roleCreateExhausted, classify: classifyRoleCreateAttempt}
		ctx = context.WithValue(ctx, preparedAttemptTraceKey{}, trace)
	}
	var waitSnapshotWriters bool
	err := executePreparedAttempts(ctx, func(ctx context.Context) (*enrolledRoleAttempt, error) {
		wait := waitSnapshotWriters
		waitSnapshotWriters = false
		return e.open(ctx, req, wait)
	}, func(ctx context.Context, a *enrolledRoleAttempt) error {
		at, err := e.review(ctx, a.conn, a.tx, a.stage)
		if err != nil {
			// The executor starts another attempt only after successful
			// cleanup. The mark is consumed even if that attempt fails to open.
			var stale roleCreateBindingPopulationChanged
			waitSnapshotWriters = errors.As(err, &stale)
			return err
		}
		noteRoleCreatePhase(ctx, "prepare-effects")
		input, err := roleSequenceInput(a.stage.request)
		if err != nil {
			return err
		}
		if a.stage.request.WritesAccessLabels() {
			budget := a.stage.plan.nativeBudget
			input, err = roleOwnAccessLabelBudgetInput(input, budget.RemainingRows(), budget.RemainingReads())
			if err != nil {
				return err
			}
		}
		noteRoleCreatePhase(ctx, "apply-effects")
		actor := a.stage.enrolled.actor
		out, err = scanRole(a.tx.QueryRow(ctx, `SELECT `+roleCols+` FROM jsonb_populate_record(NULL::kaname.roles,
kaname._authority_role_gen1_apply_v1(jsonb_build_object('type',$1::text,'id',$2::text),$3,$4,$5,$6))`,
			string(actor.Type), string(actor.ID), input, e.runtimeOID, e.runtimeName, at))
		var failure *pgconn.PgError
		if errors.As(err, &failure) {
			if failure.Code == "42501" && failure.ConstraintName == "role_own_access_label_apply" {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Access label apply authority denied")
			}
			if failure.Code == "42501" && failure.ConstraintName == "role_own_access_label_retention" {
				return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Cannot confirm retention of affected role grants")
			}
			if failure.Code == "P0001" && failure.ConstraintName == "role_gen1_stale_version" {
				return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Role was modified concurrently, retry")
			}
			if failure.Code == "23505" {
				return mapErr(err, "", string(req.Role.Name))
			}
		}
		if err != nil {
			return err
		}
		noteRoleCreatePhase(ctx, "attach-preview")
		facts, err := e.policy.roleMutationCatalog()
		if err != nil {
			return err
		}
		roles := []domain.Role{out}
		if _, err = shared.AttachRolePreview(ctx, &readTx{tx: a.tx}, facts, roles); err != nil {
			return err
		}
		out = roles[0]
		noteRoleCreatePhase(ctx, "record-effect")
		return shared.RecordOperationEffect(ctx, a.tx)
	})
	if err != nil {
		if trace != nil {
			trace.report(ctx, err)
		}
		return domain.Role{}, err
	}
	return out, nil
}
