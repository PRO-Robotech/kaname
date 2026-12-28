// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestStagedResetSecondFactorCustody(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			f := newClusterParticipantFixture(t, false)
			r := f.r
			actor := operations.Principal{Type: "user", ID: f.actor}
			if phase == "active" {
				sa := seedNativeSA(t, r.ctx, r.admin, domain.AccountID(r.a), "staged-reset-machine")
				_, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, sa)
				require.NoError(t, err)
				actor = operations.Principal{Type: "service_account", ID: sa}
				require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			ctx := callerorigin.With(operations.WithPrincipal(r.ctx, actor), callerorigin.PresentedCredential)
			if actor.Type == "user" {
				ctx = callerorigin.WithAssurance(ctx, "2")
			}
			seedResetEffectFactor(t, r, f.target)
			seat, name, _ := roleActorFiniteLogin(t, r)
			seatRepo := kanamepg.New(seat, nil)
			const install = `SELECT kaname.authority_reset_second_factor_staged_install_v1($1::regrole,$2::regrole,$3)`
			uninstalled, err := kanamepg.NewStagedResetSecondFactorWriter(ctx, r.repo, seatRepo, r.bundle)
			require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
			require.Nil(t, uninstalled)
			_, err = r.admin.Exec(ctx, install, r.role, name, true)
			require.NoError(t, err)
			writer, err := kanamepg.NewStagedResetSecondFactorWriter(ctx, r.repo, seatRepo, r.bundle)
			require.NoError(t, err)
			resolver := operationresolver.New(r.repo, nil, nil)
			ops := operations.NewRepo(r.runtime, "kaname")
			create := func(t *testing.T) operations.Operation {
				t.Helper()
				op := stagedResetPending(t, ctx, f.target, r.b)
				require.NoError(t, writer.CreateOperation(ctx, op))
				return op
			}
			assertInterrupted := func(t *testing.T, op operations.Operation) {
				t.Helper()
				result, err := resolver.Resolve(ctx, op)
				require.NoError(t, err)
				require.Equal(t, operations.OutcomeInterrupted, result.Outcome)
				require.Nil(t, result.Response)
			}
			assertInterruptedRow := func(t *testing.T, op operations.Operation) {
				t.Helper()
				stored, err := ops.Get(ctx, op.ID)
				require.NoError(t, err)
				require.True(t, stored.Done)
				require.NotNil(t, stored.Error)
				require.Equal(t, int32(codes.Internal), stored.Error.Code)
				require.Equal(t, "operation interrupted before completion", stored.Error.Message)
				require.Nil(t, stored.Response)
			}

			t.Run("producer-checks-actor-and-acr", func(t *testing.T) {
				unprivileged := callerorigin.WithAssurance(operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: f.target}), "2")
				op := stagedResetPending(t, unprivileged, f.target, r.b)
				err := writer.CreateOperation(unprivileged, op)
				resetSecondFactorPreflightError(t, err, "reset_second_factor_actor")
				if actor.Type == "user" {
					op = stagedResetPending(t, ctx, f.target, r.b)
					err = writer.CreateOperation(callerorigin.WithAssurance(ctx, "1"), op)
					require.Equal(t, codes.PermissionDenied, status.Code(err))
				}
				var rows int
				require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1`, f.target).Scan(&rows))
				require.Zero(t, rows)
			})

			t.Run("public admission", func(t *testing.T) {
				login := signedUserTestLogin(t, r, actor)

				op := stagedResetPending(t, login, f.target, r.b)
				op.ResourceID = f.target
				checkSignedUserAdmission(t, r, login, op, writer.CreateOperation)
			})
			t.Run("operation admission pending", func(t *testing.T) {
				login := signedUserTestLogin(t, r, actor)
				fenced := operationRecoveryRepo(t, r.runtime)
				reset := userapp.NewSignedResetSecondFactorUseCase(r.repo, fenced, func(context.Context) (kaname.SignedSecondFactorResetWriter, error) {
					return writer, nil
				})
				handler := userapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithResetSecondFactor(reset)
				request := &iamv1.ResetSecondFactorRequest{UserId: f.target}
				admissionCounts := signedUserAdmissionCounts(t, r, f.target)
				before := resetEffectSnapshot(t, r, f.target, "")
				t.Run("refused before execution", func(t *testing.T) {
					setOperationRecoveryGate(t, r.ctx, r.admin, true)
					defer setOperationRecoveryGate(t, r.ctx, r.admin, false)
					refused, err := handler.ResetSecondFactor(login, request)
					require.Nil(t, refused)
					require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
					require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
					require.Equal(t, admissionCounts, signedUserAdmissionCounts(t, r, f.target))
					require.Equal(t, before, resetEffectSnapshot(t, r, f.target, ""))
				})
				admitted, err := handler.ResetSecondFactor(login, request)
				require.NoError(t, err)
				committed := awaitOperation(t, r.ctx, fenced, admitted.GetId())
				require.Nil(t, committed.Error)
				require.Equal(t, actor.ID, committed.Principal.ID)
				var remainingFactors int
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.user_login_methods
					WHERE user_id=$1 AND kind IN ('totp','lookup_secret')`, f.target).Scan(&remainingFactors))
				require.Zero(t, remainingFactors)
				seedResetEffectFactor(t, r, f.target)
			})
			var completed operations.Operation
			t.Run("exact-success-survives-reenrollment-and-audit-retention", func(t *testing.T) {
				completed = create(t)
				assertInterrupted(t, completed)
				before := resetEffectSnapshot(t, r, f.target, completed.ID)
				ownerTx, _, _ := resetSecondFactorEnter(t, r, false, kaname.AuthorityIdentity)
				_, _, err := kanamepg.ApplyOwnerResetSecondFactorForTest(ctx, ownerTx, completed, kanamepg.PublicationAuthorityBundle{}, resetEffectAudit)
				resetSecondFactorPreflightError(t, err, "reset_second_factor_custody")
				require.ErrorIs(t, ownerTx.Commit(ctx), pgx.ErrTxCommitRollback)
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))

				at, response, err := writer.ApplyOperation(ctx, completed)
				require.NoError(t, err)
				stored, err := ops.Get(ctx, completed.ID)
				require.NoError(t, err)
				require.True(t, stored.Done)
				require.Nil(t, stored.Error)
				require.True(t, proto.Equal(response, stored.Response))
				var audit string
				var exact bool
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT a.id,o.signed_second_factor_reset AND o.done AND o.xmin=a.xmin
                      AND o.xmin=c.xmin AND o.xmin=m.xmin AND o.modified_at=$3 AND a.created_at=$3
                      AND c.revoke_before=$3 AND m.revoke_before=$3 AND o.principal_id=$4
                      AND NOT EXISTS (SELECT FROM ONLY kaname.user_login_methods WHERE user_id=$2 AND kind IN ('totp','lookup_secret'))
                    FROM ONLY kaname.operations o JOIN ONLY kaname.audit_outbox a ON a.id=o.second_factor_reset_audit_id
                    JOIN ONLY kaname.user_token_revocations c ON c.user_id=o.resource_id
                    JOIN ONLY kaname.minted_token_revocations m ON m.subject=o.resource_id
                    WHERE o.id=$1 AND o.resource_id=$2`, completed.ID, f.target, at, actor.ID).Scan(&audit, &exact))
				require.True(t, exact)
				seedResetEffectFactor(t, r, f.target)
				_, err = r.admin.Exec(ctx, `DELETE FROM ONLY kaname.audit_outbox WHERE id=$1`, audit)
				require.NoError(t, err)
				result, err := resolver.Resolve(ctx, completed)
				require.NoError(t, err)
				require.Equal(t, operations.OutcomeDone, result.Outcome)
				require.True(t, proto.Equal(response, result.Response))
				before = resetEffectSnapshot(t, r, f.target, completed.ID)
				replayedAt, replayed, err := writer.ApplyOperation(ctx, completed)
				require.NoError(t, err)
				require.True(t, replayedAt.Equal(at))
				require.True(t, proto.Equal(response, replayed))
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))
				different := completed
				different.CreatedAt = completed.CreatedAt.Add(time.Second)
				assertInterrupted(t, different)
			})

			t.Run("orphan-sweep-interrupts-pending-without-effect", func(t *testing.T) {
				orphan := create(t)
				before := resetEffectSnapshot(t, r, f.target, completed.ID)
				_, err := r.runtime.Exec(ctx, `UPDATE ONLY kaname.operations SET modified_at=clock_timestamp()-interval '2 hours' WHERE id=$1`, orphan.ID)
				require.NoError(t, err)
				reconciler := operations.NewReconciler(r.runtime, resolver, operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Hour})
				count, err := reconciler.Sweep(ctx)
				require.NoError(t, err)
				require.Equal(t, 1, count)
				assertInterruptedRow(t, orphan)
				_, _, err = writer.ApplyOperation(ctx, orphan)
				resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))
			})

			t.Run("generic-success-cannot-forge-receipt", func(t *testing.T) {
				pending := create(t)
				before := resetEffectSnapshot(t, r, f.target, completed.ID)
				prior, err := ops.Get(ctx, completed.ID)
				require.NoError(t, err)
				require.NoError(t, ops.MarkDone(ctx, pending.ID, prior.Response))
				assertInterruptedRow(t, pending)
				assertInterrupted(t, pending)
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))
			})

			t.Run("fenced-worker", func(t *testing.T) {
				login := signedUserTestLogin(t, r, actor)
				before := resetEffectSnapshot(t, r, f.target, completed.ID)
				fenced, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(ops))
				require.NoError(t, err)
				workerRepo := observedOperationErrorRepo{OperationRepo: fenced, rejected: make(chan error, 1)}
				expiring := userapp.NewSignedResetSecondFactorUseCase(r.repo, workerRepo, func(context.Context) (kaname.SignedSecondFactorResetWriter, error) {
					return expiredSecondFactorWriter{SignedSecondFactorResetWriter: writer, db: r.admin}, nil
				})
				pending, err := expiring.Execute(login, domain.UserID(f.target))
				require.NoError(t, err)
				workerRepo.requireRejected(t)
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))
				state := readOperationExecution(t, r.ctx, r.admin, pending.ID)
				require.NotNil(t, state.token)
				var expired bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT execution_due_at < clock_timestamp()
					FROM ONLY kaname.operations WHERE id=$1`, pending.ID).Scan(&expired))
				require.True(t, expired)
				require.False(t, state.done)
				require.Nil(t, state.responseType)
				recovered, err := fenced.RecoverOperation(r.ctx)
				require.NoError(t, err)
				require.Equal(t, kanamepg.OperationRecoveryInterrupted, recovered.Outcome)
				wait, cancel := context.WithTimeout(r.ctx, 10*time.Second)
				defer cancel()
				require.NoError(t, operations.Wait(wait))

				assertSignedResetWorker(t, r, login, f.target, writer)
				seedResetEffectFactor(t, r, f.target)
			})

			t.Run("disabled-seat-keeps-pending-closed", func(t *testing.T) {
				pending := create(t)
				before := resetEffectSnapshot(t, r, f.target, pending.ID)
				_, err := r.admin.Exec(ctx, install, r.role, name, false)
				require.NoError(t, err)
				_, _, err = writer.ApplyOperation(ctx, pending)
				require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
				assertInterrupted(t, pending)
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, pending.ID))
			})
		})
	}
}

type expiredSecondFactorWriter struct {
	kaname.SignedSecondFactorResetWriter
	db *pgxpool.Pool
}

func (w expiredSecondFactorWriter) ApplyOperation(ctx context.Context, op operations.Operation) (time.Time, *anypb.Any, error) {
	tag, err := w.db.Exec(ctx, `UPDATE ONLY kaname.operations
		SET execution_started_at=statement_timestamp()-interval '31 seconds',
		    execution_due_at=statement_timestamp()-interval '1 second'
		WHERE id=$1 AND execution_token IS NOT NULL`, op.ID)
	if err != nil {
		return time.Time{}, nil, err
	}
	if tag.RowsAffected() != 1 {
		return time.Time{}, nil, errors.New("test reset was not claimed")
	}
	return w.SignedSecondFactorResetWriter.ApplyOperation(ctx, op)
}

func assertSignedResetWorker(t *testing.T, r protocolRig, login context.Context, target string, writer kaname.SignedSecondFactorResetWriter) {
	t.Helper()
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	reset := userapp.NewSignedResetSecondFactorUseCase(r.repo, ops, func(context.Context) (kaname.SignedSecondFactorResetWriter, error) {
		return writer, nil
	})
	pending, err := reset.Execute(login, domain.UserID(target))
	require.NoError(t, err)
	stored := awaitOperation(t, r.ctx, ops, pending.ID)
	require.Nil(t, stored.Error)
	var response iamv1.User
	require.NoError(t, stored.Response.UnmarshalTo(&response))
	require.Equal(t, target, response.GetId())
	var exact bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT o.done AND o.execution_token IS NOT NULL
		AND o.xmin=a.xmin AND o.xmin=c.xmin AND o.xmin=m.xmin
		FROM ONLY kaname.operations o JOIN ONLY kaname.audit_outbox a ON a.id=o.second_factor_reset_audit_id
		JOIN ONLY kaname.user_token_revocations c ON c.user_id=o.resource_id
		JOIN ONLY kaname.minted_token_revocations m ON m.subject=o.resource_id
		WHERE o.id=$1`, pending.ID).Scan(&exact))
	require.True(t, exact)
}

func stagedResetPending(t *testing.T, ctx context.Context, target, account string) operations.Operation {
	t.Helper()
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Reset second factor of user "+target,
		&iamv1.ResetSecondFactorMetadata{UserId: target, AccountId: account})
	require.NoError(t, err)
	return op
}
