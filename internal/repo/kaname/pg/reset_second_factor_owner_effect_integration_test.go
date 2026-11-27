// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

const resetEffectAudit = domain.AuditEventID("evt_0000000000000000000001")

func TestResetSecondFactorOwnerEffect(t *testing.T) {
	for _, phase := range []string{"prepared", "active", "static-full", "published-full"} {
		t.Run(phase, func(t *testing.T) {
			f := newClusterParticipantFixture(t, false)
			r, target := f.r, f.target
			actor := operations.Principal{Type: "user", ID: f.actor}
			if phase == "static-full" {
				sa := seedNativeSA(t, r.ctx, r.admin, domain.AccountID(r.a), "reset-effect-machine")
				_, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, sa)
				require.NoError(t, err)
				actor = operations.Principal{Type: "service_account", ID: sa}
			}
			full := phase == "static-full" || phase == "published-full"
			var publication kanamepg.PublicationAuthorityBundle
			switch phase {
			case "active":
				require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
			case "static-full", "published-full":
				fullContractActivate(t, r)
				if phase == "published-full" {
					var err error
					publication, err = lifecycleOwner(r).BootstrapCatalogPublication(r.ctx, r.bundle, nil)
					require.NoError(t, err)
				}
			}
			ctx := callerorigin.With(operations.WithPrincipal(r.ctx, actor), callerorigin.PresentedCredential)
			if actor.Type == "user" {
				ctx = callerorigin.WithAssurance(ctx, "2")
			}
			seedResetEffectFactor(t, r, target)
			op := resetSecondFactorPending(t, r, target, actor)
			if phase == "prepared" {
				t.Run("owner-execute-acl", func(t *testing.T) {
					var canApply, canPrepare bool
					require.NoError(t, r.runtime.QueryRow(ctx, `SELECT has_function_privilege(current_user,
                      'kaname._authority_reset_second_factor_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)','EXECUTE'),
                      has_function_privilege(current_user,
                      'kaname._authority_reset_second_factor_effect_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text)','EXECUTE')`).Scan(&canApply, &canPrepare))
					require.False(t, canApply)
					require.False(t, canPrepare)
				})
				t.Run("human-acr-one-is-refused", func(t *testing.T) {
					before := resetEffectSnapshot(t, r, target, op.ID)
					tx, _, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					_, _, err := kanamepg.ApplyOwnerResetSecondFactorForTest(callerorigin.WithAssurance(ctx, "1"), tx, op, publication, resetEffectAudit)
					require.Equal(t, codes.PermissionDenied, status.Code(err))
					require.NotEmpty(t, status.Convert(err).Details())
					require.NoError(t, tx.Rollback(ctx))
					require.Equal(t, before, resetEffectSnapshot(t, r, target, op.ID))
				})
				t.Run("late-terminal-cas-rolls-back", func(t *testing.T) {
					before := resetEffectSnapshot(t, r, target, op.ID)
					tx, _, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					wrong := op
					wrong.CreatedAt = op.CreatedAt.Add(time.Second)
					_, _, err := kanamepg.ApplyOwnerResetSecondFactorForTest(ctx, tx, wrong, publication, resetEffectAudit)
					resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
					require.ErrorContains(t, err, "changed before completion")
					require.ErrorIs(t, tx.Commit(ctx), pgx.ErrTxCommitRollback)
					require.Equal(t, before, resetEffectSnapshot(t, r, target, op.ID))
				})
				t.Run("terminal-row-wins-the-race", func(t *testing.T) {
					competing := resetSecondFactorPending(t, r, target, actor)
					before := resetEffectSnapshot(t, r, target, op.ID)
					blocker := resetEffectBlock(t, r, `UPDATE ONLY kaname.operations SET done=true,error_code=1,
                        error_message='cancelled',modified_at=clock_timestamp() WHERE id=$1 AND NOT done`, competing.ID)
					tx, _, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					pid := int32(tx.Conn().PgConn().PID())
					done := lifecycleAsync(t, ctx, func(ctx context.Context) error {
						_, _, err := kanamepg.ApplyOwnerResetSecondFactorForTest(ctx, tx, competing, publication, resetEffectAudit)
						return err
					})
					resetEffectRelease(t, r, pid, blocker)
					resetSecondFactorPreflightError(t, lifecycleResult(t, ctx, done), "reset_second_factor_operation")
					require.NoError(t, tx.Rollback(ctx))
					stored, err := operations.NewRepo(r.admin, "kaname").Get(ctx, competing.ID)
					require.NoError(t, err)
					require.True(t, stored.Done)
					require.NotNil(t, stored.Error)
					require.Equal(t, int32(codes.Canceled), stored.Error.Code)
					require.Nil(t, stored.Response)
					require.Equal(t, before, resetEffectSnapshot(t, r, target, op.ID))
				})
			}

			t.Run("atomic-reset", func(t *testing.T) {
				before := resetEffectSnapshot(t, r, target, op.ID)
				var xmin string
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT xmin::text FROM ONLY kaname.users WHERE id=$1`, target).Scan(&xmin))
				var blockers []pgx.Tx
				if phase == "prepared" {
					blockers = []pgx.Tx{
						resetEffectBlock(t, r, `SELECT 1 FROM ONLY kaname.users WHERE id=$1 FOR SHARE`, target),
						resetEffectBlock(t, r, `SELECT kaname._authority_minted_cutoff_key_v3($1)`, target),
						resetEffectBlock(t, r, `SELECT pg_advisory_xact_lock(1262569298,hashtext($1))`, string(resetEffectAudit)),
					}
				}
				tx, _, entered := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
				pid := int32(tx.Conn().PgConn().PID())
				var at time.Time
				var response *anypb.Any
				done := lifecycleAsync(t, ctx, func(ctx context.Context) error {
					var err error
					at, response, err = kanamepg.ApplyOwnerResetSecondFactorForTest(ctx, tx, op, publication, resetEffectAudit)
					return err
				})
				release := entered
				for _, blocker := range blockers {
					release = resetEffectRelease(t, r, pid, blocker)
				}
				require.NoError(t, lifecycleResult(t, ctx, done))
				require.False(t, at.Before(release))
				require.Equal(t, before, resetEffectSnapshot(t, r, target, op.ID), "uncommitted reset is invisible on another connection")
				require.NoError(t, tx.Commit(ctx))
				stored, err := operations.NewRepo(r.admin, "kaname").Get(ctx, op.ID)
				require.NoError(t, err)
				require.True(t, stored.Done)
				require.Nil(t, stored.Error)
				require.True(t, proto.Equal(response, stored.Response))
				require.True(t, proto.Equal(op.Metadata, stored.Metadata))
				var user iamv1.User
				require.NoError(t, stored.Response.UnmarshalTo(&user))
				require.Equal(t, target, user.GetId())
				var atomic bool
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT u.xmin::text=$8 AND o.done AND o.xmin=a.xmin AND o.xmin=r.xmin AND o.xmin=m.xmin
                          AND o.resource_id=u.id AND o.account_id=u.account_id AND o.principal_type=$3 AND o.principal_id=$4
                          AND r.revoke_before=$5 AND m.revoke_before=$5 AND o.modified_at=$5 AND a.created_at=$5
                          AND r.reason=$6 AND m.reason=$6 AND r.revoked_by_user_id=$4 AND m.revoked_by=$4
                          AND a.event_type='iam.user.second_factor_reset' AND a.tenant_account_id=u.account_id
                          AND a.event_payload=jsonb_build_object('actor',$4::text,'user_id',u.id,'reason',$6::text)
                          AND EXISTS (SELECT FROM ONLY kaname.user_login_methods WHERE user_id=u.id AND kind='password')
                          AND NOT EXISTS (SELECT FROM ONLY kaname.user_login_methods WHERE user_id=u.id AND kind IN ('totp','lookup_secret'))
                        FROM ONLY kaname.users u JOIN ONLY kaname.user_token_revocations r ON r.user_id=u.id
                          JOIN ONLY kaname.minted_token_revocations m ON m.subject=u.id
                          CROSS JOIN ONLY kaname.operations o CROSS JOIN ONLY kaname.audit_outbox a WHERE u.id=$1 AND o.id=$2 AND a.id=$7`,
					target, op.ID, actor.Type, actor.ID, at, domain.RevokeReasonSecondFactorReset, string(resetEffectAudit), xmin).Scan(&atomic))
				require.True(t, atomic)
			})

			if phase == "prepared" {
				t.Run("replay-after-reenrollment-is-refused", func(t *testing.T) {
					seedResetEffectFactor(t, r, target)
					before := resetEffectSnapshot(t, r, target, op.ID)
					tx, _, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					_, _, err := kanamepg.ApplyOwnerResetSecondFactorForTest(ctx, tx, op, publication, "evt_0000000000000000000002")
					resetSecondFactorPreflightError(t, err, "reset_second_factor_operation")
					require.NoError(t, tx.Rollback(ctx))
					require.Equal(t, before, resetEffectSnapshot(t, r, target, op.ID))
				})
				t.Run("newer-cutoffs-retain-owner-and-reason", func(t *testing.T) {
					var future time.Time
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()+interval '1 hour'`).Scan(&future))
					const reason = "newer-test-cutoff"
					newerActor := domain.UserID(f.keeper)
					require.NoError(t, kanamepg.NewUserTokenRevocationRepo(r.admin).UpsertRevokeAll(ctx, domain.UserTokenRevocation{
						UserID: domain.UserID(target), RevokeBefore: future, Reason: reason, RevokedBy: newerActor,
					}, newerActor))
					var loginUpdated, mintedUpdated time.Time
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT r.updated_at,m.updated_at
                        FROM ONLY kaname.user_token_revocations r JOIN ONLY kaname.minted_token_revocations m ON m.subject=r.user_id
                        WHERE r.user_id=$1`, target).Scan(&loginUpdated, &mintedUpdated))
					fresh := resetSecondFactorPending(t, r, target, actor)
					tx, _, _ := resetSecondFactorEnter(t, r, full, kaname.AuthorityIdentity)
					at, _, err := kanamepg.ApplyOwnerResetSecondFactorForTest(ctx, tx, fresh, publication, "evt_0000000000000000000002")
					require.NoError(t, err)
					require.True(t, at.Before(future))
					require.NoError(t, tx.Commit(ctx))
					var upheld bool
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT r.revoke_before=$2 AND m.revoke_before=$2
                          AND r.reason=$3 AND m.reason=$3 AND r.revoked_by_user_id=$4 AND m.revoked_by=$4
						  AND r.updated_at=$5 AND m.updated_at=$6
						  AND NOT EXISTS (SELECT FROM ONLY kaname.user_login_methods WHERE user_id=r.user_id AND kind IN ('totp','lookup_secret'))
						  AND o.done AND o.error_code IS NULL AND o.modified_at=$8 AND o.xmin=a.xmin AND a.created_at=$8
                        FROM ONLY kaname.user_token_revocations r JOIN ONLY kaname.minted_token_revocations m ON m.subject=r.user_id
						CROSS JOIN ONLY kaname.operations o CROSS JOIN ONLY kaname.audit_outbox a
						WHERE r.user_id=$1 AND o.id=$7 AND a.id=$9`, target, future, reason, string(newerActor), loginUpdated, mintedUpdated,
						fresh.ID, at, "evt_0000000000000000000002").Scan(&upheld))
					require.True(t, upheld)
				})
			}
		})
	}
}

func seedResetEffectFactor(t *testing.T, r protocolRig, target string) {
	t.Helper()
	methods := kanamepg.NewLoginMethodRepo(r.admin)
	for _, kind := range []domain.LoginMethodKind{domain.LoginMethodTOTP, domain.LoginMethodLookupSecret} {
		_, err := methods.Create(r.ctx, domain.LoginMethod{
			UserID: domain.UserID(target), Kind: kind, State: domain.LoginMethodStateActive,
			Verifier: lmVerifier(t, "test-reset-effect"),
		})
		require.NoError(t, err)
	}
}

func resetEffectSnapshot(t *testing.T, r protocolRig, target, operation string) string {
	t.Helper()
	var image string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(u.xmin::text,to_jsonb(u),
                (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,m.kind,m.state) ORDER BY m.kind) FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id),
                (SELECT to_jsonb(r) FROM ONLY kaname.user_token_revocations r WHERE r.user_id=u.id),
                (SELECT to_jsonb(m) FROM ONLY kaname.minted_token_revocations m WHERE m.subject=u.id),
                (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.event_type='iam.user.second_factor_reset' AND a.event_payload->>'user_id'=u.id),
                (SELECT to_jsonb(o) FROM ONLY kaname.operations o WHERE o.id=$2))::text
             FROM ONLY kaname.users u WHERE u.id=$1`, target, operation).Scan(&image))
	return image
}

func resetEffectBlock(t *testing.T, r protocolRig, sql string, args ...any) pgx.Tx {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, sql, args...)
	require.NoError(t, err)
	return tx
}

func resetEffectRelease(t *testing.T, r protocolRig, pid int32, blocker pgx.Tx) time.Time {
	t.Helper()
	blockerPID := int32(blocker.Conn().PgConn().PID())
	require.Eventually(t, func() bool {
		var waiting bool
		err := r.admin.QueryRow(r.ctx, `SELECT $2::integer=ANY(pg_blocking_pids($1::integer))`, pid, blockerPID).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond)
	var release time.Time
	require.NoError(t, blocker.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&release))
	require.NoError(t, blocker.Commit(r.ctx))
	return release
}
