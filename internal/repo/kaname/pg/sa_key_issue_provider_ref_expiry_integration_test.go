// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func testProtectedProviderRefExpiryAfterQuotaWait(
	t *testing.T, parent context.Context, r protocolRig, seat *pgxpool.Pool,
	newWriter func(*testing.T, *pgxpool.Pool) *kanamepg.SAKeyIssueWriter, actorID string, svaID domain.ServiceAccountID,
) {
	t.Helper()
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	writer := newWriter(t, seat)
	store := kanamepg.NewWorkloadFederationRepo(r.admin)
	publicPEM := saKeyIssuePublicPEM(t)
	for _, tc := range []struct {
		name        string
		deadlineSQL string
	}{
		{name: "issuer", deadlineSQL: `UPDATE kaname.external_issuers SET not_after=$2 WHERE id=$1`},
		{name: "policy", deadlineSQL: `UPDATE kaname.external_issuer_policies SET not_after=$2 WHERE provider_id=$1 AND version=1`},
		{name: "snapshot", deadlineSQL: `UPDATE kaname.external_issuer_keyset_snapshots SET stale_after=$2
 WHERE provider_id=$1 AND policy_version=1 AND generation=1`},
		{name: "binding"},
		{name: "credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(declarerCtx(parent, actorID), 10*time.Second)
			defer cancel()

			provider, policy, err := store.CreateIssuerWithPolicy(ctx, workloadfed.ExternalIssuer{
				ID: "wip_protected_expiry_" + tc.name, AccountID: r.a, Name: "expiry-" + tc.name,
				Issuer: "https://issuer.example.test/" + tc.name, Profile: workloadfed.ProfileKubernetes,
				AssertionAudience: "https://kaname.example.test/r4/expiry/" + tc.name,
			}, workloadfed.IssuerPolicy{
				Version: 1, TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
				AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
			}, actorID)
			require.NoError(t, err)
			_, err = store.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
				ProviderID: provider.ID, PolicyVersion: policy.Version, FreshnessWindow: time.Hour, Actor: actorID,
				Keys: []workloadfed.IssuerKey{{
					ID: "wik_protected_expiry_" + tc.name, KID: "expiry-fixture", Algorithm: "ES256", PublicKeyPEM: publicPEM,
				}},
			})
			require.NoError(t, err)
			old, spec := providerRefIssueFixture(actorID, svaID, "old-"+tc.name, provider, policy)
			_, err = writer.IssueProviderRefSAKey(ctx, actor, old, spec)
			require.NoError(t, err)
			replacement, _ := providerRefIssueFixture(actorID, svaID, "next-"+tc.name, provider, policy)
			spec.ReplacesKeyID = old.ID

			trace := &providerReplacementTrace{}
			cfg := seat.Config()
			cfg.ConnConfig.Tracer = trace
			replacing := newWriter(t, openSecretSweepReplica(t, cfg))
			quota, err := r.admin.Begin(ctx)
			require.NoError(t, err)
			lifecycleRollback(t, quota)
			const quotaUsed = `
SELECT used FROM ONLY kaname.project_resource_quotas
 WHERE carrier_type='iam.serviceAccount' AND carrier_id=$1 AND kind='iam.serviceAccount.credential'`
			var before int64
			require.NoError(t, quota.QueryRow(ctx, quotaUsed+" FOR UPDATE", svaID).Scan(&before))
			quotaPID := int32(quota.Conn().PgConn().PID())

			var deadline time.Time
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp() + interval '2 seconds'`).Scan(&deadline))
			switch tc.name {
			case "binding":
				spec.NotAfter = &deadline
			case "credential":
				replacement.ExpiresAt = &deadline
			default:
				tag, err := r.admin.Exec(ctx, tc.deadlineSQL, provider.ID, deadline)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			done := lifecycleAsync(t, ctx, func(attempt context.Context) error {
				_, err := replacing.IssueProviderRefSAKey(attempt, actor, replacement, spec)
				return err
			})
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var waiting bool
				require.NoError(c, r.admin.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
 WHERE $1 = ANY(pg_catalog.pg_blocking_pids(pid))
   AND position('SELECT kaname.authority_sa_key_issue_prewait_v1(' IN query)=1)
`, quotaPID).Scan(&waiting))
				require.True(c, waiting, "protected preparation reached the exact credential quota row")
			}, 4*time.Second, 10*time.Millisecond)
			var live bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp() < $1`, deadline).Scan(&live))
			require.True(t, live, "the deadline must still be live after preparation reaches the quota wait")
			_, err = r.admin.Exec(ctx, `SELECT pg_sleep_until($1)`, deadline)
			require.NoError(t, err)
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp() < $1`, deadline).Scan(&live))
			require.False(t, live, "only release the quota row after expiration")
			require.NoError(t, quota.Commit(ctx))

			require.ErrorIs(t, lifecycleResult(t, ctx, done), workloadfed.ErrChainInactive)
			require.Equal(t, 1, trace.snapshots)
			require.Len(t, trace.prewait, 1)
			require.NoError(t, trace.prewait[0])
			require.Len(t, trace.execute, 1)
			var expiry *pgconn.PgError
			require.ErrorAs(t, trace.execute[0], &expiry)
			require.Equal(t, "55000", expiry.Code)
			require.Equal(t, "sa_key_provider_ref_chain_inactive", expiry.ConstraintName)
			requireProviderRefReplacementEffects(t, ctx, r.admin, old.ID, replacement.ID, [6]int{1, 1, 0, 0, 0, 0})
			var after int64
			require.NoError(t, r.admin.QueryRow(ctx, quotaUsed, svaID).Scan(&after))
			require.Equal(t, before, after)
			var cutoff bool
			require.NoError(t, r.admin.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM kaname.minted_token_revocations WHERE subject=$1)
`, old.ID).Scan(&cutoff))
			require.False(t, cutoff, "refusal leaves the old credential without a removal cutoff")
		})
	}
}

func testProtectedProviderRefExpiryAfterAuditWait(
	t *testing.T, parent context.Context, r protocolRig, seat *pgxpool.Pool,
	newWriter func(*testing.T, *pgxpool.Pool) *kanamepg.SAKeyIssueWriter, actorID string, svaID domain.ServiceAccountID,
	provider workloadfed.ExternalIssuer, policy workloadfed.IssuerPolicy,
) {
	t.Helper()
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	writer := newWriter(t, seat)
	ops := operationRecoveryRepo(t, r.runtime)
	siem := auditdelivery.NewPGOutboxStore(r.admin)
	_, _, err := siem.EnsureSIEMBudget(parent)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		expires bool
	}{
		{name: "expired", expires: true},
		{name: "live"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(declarerCtx(parent, actorID), 10*time.Second)
			defer cancel()

			old, spec := providerRefIssueFixture(actorID, svaID, "audit-old-"+tc.name, provider, policy)
			old, err := writer.IssueProviderRefSAKey(ctx, actor, old, spec)
			require.NoError(t, err)
			cutoffs := kanamepg.NewMintedTokenRevocationRepo(r.admin)
			cutoff := old.CreatedAt.Add(-time.Hour)
			require.NoError(t, cutoffs.Revoke(ctx, string(old.ID), cutoff, "synthetic prior cutoff", actorID))
			oldImage := func() string {
				t.Helper()
				var fingerprint string
				require.NoError(t, r.admin.QueryRow(ctx, `
SELECT encode(sha256(convert_to(jsonb_build_array(
    c.xmin::text,to_jsonb(c),b.xmin::text,to_jsonb(b),v.xmin::text,to_jsonb(v))::text,'UTF8')),'hex')
FROM ONLY kaname.service_account_oauth_clients c
JOIN ONLY kaname.federated_subject_bindings b ON b.credential_id=c.id
JOIN ONLY kaname.minted_token_revocations v ON v.subject=c.id
WHERE c.id=$1`, old.ID).Scan(&fingerprint))
				return fingerprint
			}
			before := oldImage()
			replacement, _ := providerRefIssueFixture(actorID, svaID, "audit-next-"+tc.name, provider, policy)
			spec.ReplacesKeyID = old.ID
			op := operationFor(t, ctx, &iamv1.IssueSAKeyMetadata{
				ServiceAccountId: string(svaID), KeyId: string(replacement.ID), AccountId: r.a,
			})
			require.NoError(t, ops.Create(ctx, op))
			require.NoError(t, shared.CheckCredentialAdmission(ctx, ops, &op))
			work, stop, err := shared.StartOperation(ctx, ops, op.ID)
			require.NoError(t, err)
			defer stop()
			admission := readOperationExecution(t, ctx, r.admin, op.ID)
			require.NotNil(t, admission.token)
			require.False(t, admission.done)
			require.Nil(t, admission.effect)
			require.Nil(t, admission.responseType)
			work, _ = shared.NewIssueWitness(shared.WithIssueAdmission(work, op.Metadata), func(saved domain.ServiceAccountOAuthClient) proto.Message {
				return &iamv1.IssueSAKeyResponse{
					ClientId: string(saved.ID), KeyId: string(saved.ID),
					Key: &iamv1.ServiceAccountOAuthClient{
						Id: string(saved.ID), SvaId: string(saved.SvaID), ExpiresAt: shared.TimestampProto(*saved.ExpiresAt),
					},
				}
			})

			trace := &providerReplacementTrace{}
			cfg := seat.Config()
			cfg.ConnConfig.Tracer = trace
			executor := openSecretSweepReplica(t, cfg)
			replacing := newWriter(t, executor)
			var writerPID int32
			var lockTimeoutMS int64
			require.NoError(t, executor.QueryRow(ctx, `
SELECT pg_backend_pid(), setting::bigint FROM pg_catalog.pg_settings WHERE name='lock_timeout'`).Scan(&writerPID, &lockTimeoutMS))
			lockTimeout := time.Duration(lockTimeoutMS) * time.Millisecond
			lifetime := time.Minute
			if tc.expires {
				lifetime = 2 * time.Second
				if lockTimeout > 0 {
					lifetime = min(lifetime, lockTimeout/2)
				}
			}

			budget, err := r.admin.Begin(ctx)
			require.NoError(t, err)
			lifecycleRollback(t, budget)
			var pending, capacity int64
			require.NoError(t, budget.QueryRow(ctx, `
SELECT pending,max_depth-emergency_reserve FROM ONLY kaname.workload_siem_budget
WHERE singleton FOR NO KEY UPDATE`).Scan(&pending, &capacity))
			require.Greater(t, capacity, pending+1, "the test waits for accounting with room for the new event")
			requireSIEMPending(t, ctx, r, siem, pending)

			var deadline time.Time
			require.NoError(t, r.admin.QueryRow(ctx, `
SELECT clock_timestamp() + $1::bigint * interval '1 microsecond'`, lifetime.Microseconds()).Scan(&deadline))
			replacement.ExpiresAt, spec.NotAfter = &deadline, &deadline
			done := lifecycleAsync(t, work, func(attempt context.Context) error {
				_, err := replacing.IssueProviderRefSAKey(attempt, actor, replacement, spec)
				return err
			})
			const executeWait = `
SELECT a.query_start,clock_timestamp() FROM pg_catalog.pg_stat_activity a
WHERE a.pid=$1 AND a.wait_event_type='Lock' AND $2 = ANY(pg_catalog.pg_blocking_pids(a.pid))
  AND position('FROM kaname.authority_sa_key_issue_execute_v1(' IN a.query)>0
  AND EXISTS (SELECT FROM pg_catalog.pg_locks l WHERE l.pid=a.pid AND l.granted
      AND l.relation='kaname.project_resource_quotas'::regclass AND l.mode='RowExclusiveLock')`
			budgetPID := int32(budget.Conn().PgConn().PID())
			var queryStart, observedAt time.Time
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				require.NoError(c, r.admin.QueryRow(ctx, executeWait, writerPID, budgetPID).Scan(&queryStart, &observedAt),
					"the execute command waits on the SIEM budget after taking the credential quota lock")
			}, 4*time.Second, 5*time.Millisecond)
			require.True(t, observedAt.Before(deadline), "the new pair must still be live when the SIEM wait is observed")
			if tc.expires {
				if lockTimeout > 0 {
					require.True(t, deadline.Before(queryStart.Add(lockTimeout)),
						"the new pair expires before the unchanged lock_timeout")
				}
				_, err = r.admin.Exec(ctx, `SELECT pg_sleep_until($1)`, deadline)
				require.NoError(t, err)
				var stillWaitingSince time.Time
				require.NoError(t, r.admin.QueryRow(ctx, executeWait, writerPID, budgetPID).Scan(&stillWaitingSince, &observedAt),
					"the same execute command must still be blocked when the deadline expires")
				require.Equal(t, queryStart, stillWaitingSince)
				require.False(t, observedAt.Before(deadline))
			}
			require.NoError(t, budget.Commit(ctx))
			issueErr := lifecycleResult(t, ctx, done)
			require.Equal(t, 1, trace.snapshots)
			require.Len(t, trace.prewait, 1)
			require.NoError(t, trace.prewait[0])
			require.Len(t, trace.execute, 1)

			if tc.expires {
				require.ErrorIs(t, issueErr, workloadfed.ErrChainInactive)
				var expiry *pgconn.PgError
				require.ErrorAs(t, trace.execute[0], &expiry)
				require.Equal(t, "55000", expiry.Code)
				require.Equal(t, "sa_key_provider_ref_chain_inactive", expiry.ConstraintName)
				require.Equal(t, "SA credential provider reference inactive after audit", expiry.Message)
				requireProviderRefReplacementEffects(t, ctx, r.admin, old.ID, replacement.ID, [6]int{1, 1, 0, 0, 0, 0})
				require.Equal(t, before, oldImage(), "the original credential, binding and cutoff retain their exact images")
				var invalidations int
				require.NoError(t, r.admin.QueryRow(ctx, `
SELECT count(*) FROM kaname.federation_invalidation_events WHERE object_id IN ($1,$2)
`, old.ID, replacement.ID).Scan(&invalidations))
				require.Zero(t, invalidations)
				require.Equal(t, admission, readOperationExecution(t, ctx, r.admin, op.ID),
					"an expired replacement must leave no positive operation receipt")
				requireSIEMPending(t, ctx, r, siem, pending)
				require.NoError(t, ops.MarkError(work, op.ID, status.New(codes.FailedPrecondition, issueErr.Error()).Proto()))
				return
			}
			require.NoError(t, issueErr)
			require.NoError(t, trace.execute[0])
			requireProviderRefReplacementEffects(t, ctx, r.admin, old.ID, replacement.ID, [6]int{0, 0, 1, 1, 1, 1})
			updated, found, err := cutoffs.RevokedBefore(ctx, string(old.ID))
			require.NoError(t, err)
			require.True(t, found && updated.After(cutoff))
			requireSIEMPending(t, ctx, r, siem, pending+1)
			receipt := awaitProviderRefReceipt(t, ctx, ops, op.ID)
			var reply iamv1.IssueSAKeyResponse
			require.NoError(t, receipt.Response.UnmarshalTo(&reply))
			require.Equal(t, string(replacement.ID), reply.GetKeyId())
			require.Equal(t, string(svaID), reply.GetKey().GetSvaId())
			require.True(t, proto.Equal(shared.TimestampProto(deadline), reply.GetKey().GetExpiresAt()))
		})
	}
}
