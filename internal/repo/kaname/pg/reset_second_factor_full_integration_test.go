// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestFullResetSecondFactorCustody(t *testing.T) {
	for _, phase := range []string{"static-full", "published-full"} {
		t.Run(phase, func(t *testing.T) {
			f := newClusterParticipantFixture(t, false)
			r := f.r
			actor := operations.Principal{Type: "user", ID: f.actor}
			if phase == "published-full" {
				sa := seedNativeSA(t, r.ctx, r.admin, domain.AccountID(r.a), "full-reset-machine")
				_, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, sa)
				require.NoError(t, err)
				actor = operations.Principal{Type: "service_account", ID: sa}
			}
			caller := callerorigin.With(operations.WithPrincipal(r.ctx, actor), callerorigin.PresentedCredential)
			if actor.Type == "user" {
				caller = callerorigin.WithAssurance(caller, "2")
			}
			seedResetEffectFactor(t, r, f.target)
			seat, seatName, _ := roleActorFiniteLogin(t, r)
			full, runtimeContract := fullContractActivate(t, r)
			owner := lifecycleOwner(r)
			var publication kanamepg.PublicationAuthorityBundle
			var roles *kanamepg.RolePolicyWriters
			ctx := caller
			var store *authzsnapshot.Store
			if phase == "published-full" {
				var err error
				publication, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
				require.NoError(t, err)
				store, err = authzsnapshot.NewStore(kanamepg.NewCatalogRepo(r.runtime), time.Minute)
				require.NoError(t, err)
				require.NoError(t, store.Refresh(r.ctx))
				ctx, err = store.Pin(caller)
				require.NoError(t, err)
				roles, runtimeContract = fullResetPublishedRoles(t, r, kanamepg.New(seat, nil), publication)
			} else {
				roles = groupCreationRoleWriters(t, r, full, seat)
			}
			const install = `SELECT kaname.authority_reset_second_factor_full_install_v1($1::regrole,$2::regrole,true)`
			t.Run("requires-owner-enrollment", func(t *testing.T) {
				uninstalled, err := kanamepg.NewEnrolledResetSecondFactorWriter(ctx, roles, publication.Revision, publication.Digest)
				require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
				require.Nil(t, uninstalled)
				_, err = r.runtime.Exec(ctx, install, r.role, seatName)
				resetSecondFactorPreflightError(t, err, "")
				_, err = seat.Exec(ctx, install, r.role, seatName)
				resetSecondFactorPreflightError(t, err, "")
				_, err = r.admin.Exec(ctx, install, r.role, seatName)
				require.NoError(t, err)
				const currentACL = `SELECT count(*) FROM pg_catalog.pg_proc p
                    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname='kaname' AND p.proname=ANY($1::text[])
                      AND has_function_privilege(current_user,p.oid,'EXECUTE')`
				exports := []string{"authority_reset_second_factor_full_ready_v1", "authority_reset_second_factor_full_create_v1", "authority_reset_second_factor_full_apply_v1"}
				private := []string{"_authority_reset_second_factor_full_enter_v1", "_authority_reset_second_factor_full_prepare_v1", "_authority_reset_second_factor_full_effect_v1"}
				var count int
				require.NoError(t, r.runtime.QueryRow(ctx, currentACL, exports).Scan(&count))
				require.Zero(t, count)
				require.NoError(t, seat.QueryRow(ctx, currentACL, exports).Scan(&count))
				require.Equal(t, len(exports), count)
				require.NoError(t, seat.QueryRow(ctx, currentACL, private).Scan(&count))
				require.Zero(t, count)
			})
			writer, err := kanamepg.NewEnrolledResetSecondFactorWriter(ctx, roles, publication.Revision, publication.Digest)
			require.NoError(t, err)
			resolver := operationresolver.New(r.repo, nil, nil)
			ops := operations.NewRepo(r.runtime, "kaname")
			create := func(t *testing.T) operations.Operation {
				t.Helper()
				op := stagedResetPending(t, ctx, f.target, r.b)
				require.NoError(t, writer.CreateOperation(ctx, op))
				return op
			}

			t.Run("requires-assurance-or-published-pin", func(t *testing.T) {
				op := stagedResetPending(t, ctx, f.target, r.b)
				if phase == "static-full" {
					err := writer.CreateOperation(callerorigin.WithAssurance(ctx, "1"), op)
					require.Equal(t, codes.PermissionDenied, status.Code(err))
				} else {
					err := writer.CreateOperation(caller, op)
					require.ErrorIs(t, err, authzsnapshot.ErrUnconfirmed)
					_, _, err = writer.ApplyOperation(caller, op)
					require.ErrorIs(t, err, authzsnapshot.ErrUnconfirmed)
				}
				_, err := ops.Get(ctx, op.ID)
				require.ErrorIs(t, err, operations.ErrNotFound)
			})

			t.Run("public admission", func(t *testing.T) {
				login := signedUserTestLogin(t, r, actor)
				if store != nil {
					pinned, err := store.Pin(login)
					require.NoError(t, err)
					login = pinned
				}
				op := stagedResetPending(t, login, f.target, r.b)
				op.ResourceID = f.target
				checkSignedUserAdmission(t, r, login, op, writer.CreateOperation)
			})
			var completed operations.Operation
			t.Run("exact-receipt-and-reenrollment", func(t *testing.T) {
				completed = create(t)
				pending, err := resolver.Resolve(ctx, completed)
				require.NoError(t, err)
				require.Equal(t, operations.OutcomeInterrupted, pending.Outcome)
				at, response, err := writer.ApplyOperation(ctx, completed)
				require.NoError(t, err)
				id := r.bundle.Identity()
				var exact bool
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT o.done AND o.xmin=a.xmin AND o.xmin=c.xmin AND o.xmin=m.xmin
                        AND o.second_factor_reset_full_pin=jsonb_build_array($5::text,$6::text,$7::text,$8::bigint,$9::text)
                        AND o.principal_type=$3 AND o.principal_id=$4 AND o.modified_at=$10 AND a.created_at=$10
                        AND c.revoke_before=$10 AND m.revoke_before=$10
                        AND NOT EXISTS (SELECT FROM ONLY kaname.user_login_methods WHERE user_id=$2 AND kind IN ('totp','lookup_secret'))
                     FROM ONLY kaname.operations o JOIN ONLY kaname.audit_outbox a ON a.id=o.second_factor_reset_audit_id
                       JOIN ONLY kaname.user_token_revocations c ON c.user_id=o.resource_id
                       JOIN ONLY kaname.minted_token_revocations m ON m.subject=o.resource_id
                     WHERE o.id=$1 AND o.resource_id=$2`, completed.ID, f.target, actor.Type, actor.ID, id.ModelID, id.CatalogID,
					id.ProjectorVersion, publication.Revision, publication.Digest, at).Scan(&exact))
				require.True(t, exact)
				seedResetEffectFactor(t, r, f.target)
				before := resetEffectSnapshot(t, r, f.target, completed.ID)
				replayedAt, replayed, err := writer.ApplyOperation(ctx, completed)
				require.NoError(t, err)
				require.True(t, replayedAt.Equal(at))
				require.True(t, proto.Equal(response, replayed))
				result, err := resolver.Resolve(ctx, completed)
				require.NoError(t, err)
				require.Equal(t, operations.OutcomeDone, result.Outcome)
				require.True(t, proto.Equal(response, result.Response))
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))
			})

			t.Run("orphan-has-no-reset-effect", func(t *testing.T) {
				orphan := create(t)
				before := resetEffectSnapshot(t, r, f.target, completed.ID)
				_, err := r.runtime.Exec(ctx, `UPDATE ONLY kaname.operations SET modified_at=clock_timestamp()-interval '2 hours' WHERE id=$1`, orphan.ID)
				require.NoError(t, err)
				reconciler := operations.NewReconciler(r.runtime, resolver, operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Hour})
				count, err := reconciler.Sweep(ctx)
				require.NoError(t, err)
				require.Equal(t, 1, count)
				stored, err := ops.Get(ctx, orphan.ID)
				require.NoError(t, err)
				require.True(t, stored.Done)
				require.NotNil(t, stored.Error)
				require.Equal(t, int32(codes.Internal), stored.Error.Code)
				require.Nil(t, stored.Response)
				_, _, err = writer.ApplyOperation(ctx, orphan)
				resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
				require.Equal(t, before, resetEffectSnapshot(t, r, f.target, completed.ID))
			})

			t.Run("fenced-worker", func(t *testing.T) {
				login := signedUserTestLogin(t, r, actor)
				if store != nil {
					pinned, err := store.Pin(login)
					require.NoError(t, err)
					login = pinned
				}
				assertSignedResetWorker(t, r, login, f.target, writer)
				seedResetEffectFactor(t, r, f.target)
			})

			if phase == "published-full" {
				t.Run("rotation-refuses-stale-and-unactivated-pins", func(t *testing.T) {
					pending := create(t)
					before := resetEffectSnapshot(t, r, f.target, pending.ID)
					next := appendActivationPublication(t, r, runtimeContract, publication.Revision+1)
					require.Equal(t, publication.Digest, next.Digest)
					require.Equal(t, publication.Bundle.Identity(), next.Bundle.Identity())
					_, _, err := writer.ApplyOperation(ctx, pending)
					require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
					_, err = kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, next)
					require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
					require.Equal(t, before, resetEffectSnapshot(t, r, f.target, pending.ID))

					advanced, err := owner.AdvanceNextCatalogPublication(r.ctx, next)
					require.NoError(t, err)
					require.True(t, advanced)
					_, _, err = writer.ApplyOperation(ctx, pending)
					require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
					require.NoError(t, store.Refresh(r.ctx))
					current, err := store.Pin(caller)
					require.NoError(t, err)
					_, _, err = writer.ApplyOperation(current, pending)
					require.ErrorIs(t, err, authzsnapshot.ErrUnconfirmed)
					currentRoles, _ := fullResetPublishedRoles(t, r, kanamepg.New(seat, nil), next)
					nextWriter, err := kanamepg.NewEnrolledResetSecondFactorWriter(current, currentRoles, next.Revision, next.Digest)
					require.NoError(t, err)
					_, _, err = nextWriter.ApplyOperation(current, pending)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
					_, _, err = nextWriter.ApplyOperation(current, completed)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
					require.Equal(t, before, resetEffectSnapshot(t, r, f.target, pending.ID))
					fresh := stagedResetPending(t, current, f.target, r.b)
					require.NoError(t, nextWriter.CreateOperation(current, fresh))
					_, response, err := nextWriter.ApplyOperation(current, fresh)
					require.NoError(t, err)
					require.NotNil(t, response)
				})
			}
		})
	}
}

func fullResetPublishedRoles(t *testing.T, r protocolRig, seat *kanamepg.Repository, publication kanamepg.PublicationAuthorityBundle) (*kanamepg.RolePolicyWriters, *kanamepg.FullWriterContract) {
	t.Helper()
	runtimeContract, err := kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, publication)
	require.NoError(t, err)
	seatContract, err := kanamepg.NewPublishedFullWriterContract(r.ctx, seat, publication)
	require.NoError(t, err)
	primary, err := r.repo.WithFullWriterContract(runtimeContract)
	require.NoError(t, err)
	seat, err = seat.WithFullWriterContract(seatContract)
	require.NoError(t, err)
	role, err := kanamepg.NewRolePolicyWriters(r.ctx, primary, seat, publication.Bundle)
	require.NoError(t, err)
	return role, runtimeContract
}
