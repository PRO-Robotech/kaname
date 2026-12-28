// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type providerRefIssueTrace struct{ credentialWrite atomic.Bool }

func (trace *providerRefIssueTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	sql := strings.TrimSpace(q.SQL)
	if strings.HasPrefix(sql, "DELETE FROM kaname.service_account_oauth_clients") ||
		strings.HasPrefix(sql, "INSERT INTO kaname.service_account_oauth_clients") {
		trace.credentialWrite.Store(true)
	}
	return ctx
}

func (*providerRefIssueTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestIntegration_WorkloadFederationRawIssueExpiryAfterLock(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := kanamepg.NewWorkloadFederationRepo(pool)
	actor := mustSeedUser(t, ctx, pool, "raw-issue-expiry")
	account := seedAccount(t, ctx, kanamepg.New(pool, nil), "raw-issue-expiry", actor)
	_, publicPEM := genES256PEM(t)

	const (
		saQuery         = `SELECT 1 FROM kaname.service_accounts WHERE id = $1 FOR UPDATE`
		credentialQuery = `SELECT 1 FROM kaname.service_account_oauth_clients WHERE id = $1 FOR UPDATE`
		quotaQuery      = `SELECT used FROM ONLY kaname.project_resource_quotas
 WHERE carrier_type='iam.serviceAccount' AND carrier_id=$1 AND kind='iam.serviceAccount.credential'`
	)
	for _, tc := range []struct {
		name          string
		deadlineSQL   string
		expireKey     bool
		expireBinding bool
		waitOnSA      bool
		waitOnQuota   bool
		create        bool
		disableSA     bool
	}{
		{
			name: "issuer-after-service-account-lock", waitOnSA: true,
			deadlineSQL: `UPDATE kaname.external_issuers SET not_after = $2 WHERE id = $1`,
		},
		{
			name:        "policy-after-credential-lock",
			deadlineSQL: `UPDATE kaname.external_issuer_policies SET not_after = $2 WHERE provider_id = $1 AND version = 1`,
		},
		{
			name: "snapshot-after-credential-lock",
			deadlineSQL: `UPDATE kaname.external_issuer_keyset_snapshots SET stale_after = $2
 WHERE provider_id = $1 AND policy_version = 1 AND generation = 1`,
		},
		{name: "credential-expiry-after-service-account-lock", expireKey: true, waitOnSA: true, create: true},
		{name: "binding-expiry-after-credential-lock", expireBinding: true},
		{name: "disabled-service-account", waitOnSA: true, disableSA: true},
		{name: "live-replacement-after-credential-lock"},
		{name: "issuer-after-quota-lock", waitOnQuota: true,
			deadlineSQL: `UPDATE kaname.external_issuers SET not_after = $2 WHERE id = $1`},
		{name: "policy-after-quota-lock", waitOnQuota: true,
			deadlineSQL: `UPDATE kaname.external_issuer_policies SET not_after = $2 WHERE provider_id = $1 AND version = 1`},
		{name: "snapshot-after-quota-lock", waitOnQuota: true,
			deadlineSQL: `UPDATE kaname.external_issuer_keyset_snapshots SET stale_after = $2
 WHERE provider_id = $1 AND policy_version = 1 AND generation = 1`},
		{name: "credential-expiry-after-quota-lock", waitOnQuota: true, expireKey: true, create: true},
		{name: "binding-expiry-after-quota-lock", waitOnQuota: true, expireBinding: true},
		{name: "live-replacement-after-quota-lock", waitOnQuota: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			svaID := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
			_, err := pool.Exec(ctx, `
INSERT INTO kaname.service_accounts (id, account_id, name, enabled)
VALUES ($1, $2, $3, true)`, svaID, account.ID, tc.name)
			require.NoError(t, err)

			issuer, policy, err := repo.CreateIssuerWithPolicy(ctx, workloadfed.ExternalIssuer{
				ID: "wip_" + tc.name, AccountID: string(account.ID), Name: tc.name,
				Issuer: "https://issuer.example.invalid/" + tc.name, Profile: workloadfed.ProfileKubernetes,
				AssertionAudience: "https://kaname.example.invalid/r4/" + tc.name,
			}, workloadfed.IssuerPolicy{
				Version: 1, TrustMode: workloadfed.TrustModeManagedPush, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
				MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
			}, string(actor))
			require.NoError(t, err)
			_, err = repo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
				ProviderID: issuer.ID, PolicyVersion: policy.Version, ExpectedGeneration: 0,
				FreshnessWindow: 30 * time.Minute, Actor: string(actor),
				Keys: []workloadfed.IssuerKey{{
					ID: "wik_" + tc.name, KID: "expiry-fixture", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: publicPEM,
				}},
			})
			require.NoError(t, err)
			in := kanamepg.IssueProviderRefBindingInput{
				CredentialID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)),
				SvaID:        svaID, CreatedByUserID: actor, Name: "old", DeclaredAudiences: []string{"https://access.example.invalid"},
				ProviderID: issuer.ID, PolicyVersion: policy.Version, PolicyDigest: policy.Digest,
				Subject: "system:serviceaccount:fixture:old", Actor: string(actor),
			}
			old, err := repo.IssueProviderRefBinding(ctx, in)
			require.NoError(t, err)
			in.CredentialID = domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
			in.Name = "next"
			if tc.create {
				in.Subject = "system:serviceaccount:fixture:next"
			} else {
				in.ReplacesKeyID = domain.SAOAuthClientID(old.CredentialID)
			}

			trace := &providerRefIssueTrace{}
			cfg := pool.Config()
			cfg.MaxConns = 1
			cfg.ConnConfig.Tracer = trace
			writer, err := pgxpool.NewWithConfig(ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(writer.Close)
			var writerPID int32
			require.NoError(t, writer.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID))

			lockSQL, lockID := credentialQuery, old.CredentialID
			relation, waitingMode := "service_account_oauth_clients", "FOR UPDATE"
			if tc.waitOnSA {
				lockSQL, lockID = saQuery, string(svaID)
				relation, waitingMode = "service_accounts", "FOR SHARE"
			} else if tc.waitOnQuota {
				// The holder touches only the quota row. Its blocker is the raw
				// INSERT or DELETE waiting in the credential count trigger.
				lockSQL, lockID = quotaQuery+" FOR UPDATE", string(svaID)
				relation, waitingMode = "service_account_oauth_clients", "DELETE FROM"
				if tc.create {
					waitingMode = "INSERT INTO"
				}
			}
			blocker, err := pool.Begin(ctx)
			require.NoError(t, err)
			lifecycleRollback(t, blocker)
			var locked int
			require.NoError(t, blocker.QueryRow(ctx, lockSQL, lockID).Scan(&locked))
			blockerPID := int32(blocker.Conn().PgConn().PID())

			var deadline *time.Time
			if tc.deadlineSQL != "" || tc.expireKey || tc.expireBinding {
				var next time.Time
				require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp() + interval '2 seconds'`).Scan(&next))
				deadline = &next
			}
			if tc.deadlineSQL != "" {
				tag, err := pool.Exec(ctx, tc.deadlineSQL, issuer.ID, deadline)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			if tc.expireKey {
				in.ExpiresAt = deadline
			}
			if tc.expireBinding {
				in.NotAfter = deadline
			}

			writerRepo := kanamepg.NewWorkloadFederationRepo(writer)
			done := lifecycleAsync(t, ctx, func(ctx context.Context) error {
				_, err := writerRepo.IssueProviderRefBinding(ctx, in)
				return err
			})
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var waiting bool
				err := pool.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM pg_catalog.pg_stat_activity
     WHERE pid = $1 AND $2 = ANY (pg_catalog.pg_blocking_pids(pid))
       AND position('kaname.' || $3 IN query) > 0
       AND position($4 IN query) > 0
)`, writerPID, blockerPID, relation, waitingMode).Scan(&waiting)
				require.NoError(c, err)
				require.True(c, waiting, "raw issue is waiting on the intended row lock")
			}, 4*time.Second, 10*time.Millisecond)
			if deadline != nil {
				var stillLive bool
				require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp() < $1`, deadline).Scan(&stillLive))
				require.True(t, stillLive, "the deadline must still be live at the observed row wait")
				_, err := pool.Exec(ctx, `SELECT pg_sleep_until($1)`, deadline)
				require.NoError(t, err)
				var expired bool
				require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp() >= $1`, deadline).Scan(&expired))
				require.True(t, expired, "the deadline must expire before releasing the row")
			}
			if tc.disableSA {
				_, err := blocker.Exec(ctx, `UPDATE kaname.service_accounts SET enabled = false WHERE id = $1`, svaID)
				require.NoError(t, err)
			}
			require.NoError(t, blocker.Commit(ctx))

			err = lifecycleResult(t, ctx, done)
			refused := deadline != nil || tc.disableSA
			if refused {
				require.ErrorIs(t, err, workloadfed.ErrChainInactive)
				require.Equal(t, tc.waitOnQuota, trace.credentialWrite.Load(),
					"only a wait inside the quota trigger can reach a provisional credential write")
			} else {
				require.NoError(t, err)
				require.True(t, trace.credentialWrite.Load())
			}

			var oldCredential, newCredential, cutoff bool
			if tc.waitOnQuota {
				var used int
				require.NoError(t, pool.QueryRow(ctx, quotaQuery, svaID).Scan(&used))
				require.Equal(t, locked, used, "rejection or replacement preserves the credential count")
			}
			var oldRevision, newRevision, newAudit, invalidations int64
			require.NoError(t, pool.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM kaname.service_account_oauth_clients WHERE id = $1),
       EXISTS (SELECT FROM kaname.service_account_oauth_clients WHERE id = $2),
       EXISTS (SELECT FROM kaname.minted_token_revocations WHERE subject = $1),
       COALESCE((SELECT object_revision FROM kaname.federated_subject_bindings WHERE credential_id = $1), 0),
       COALESCE((SELECT object_revision FROM kaname.federated_subject_bindings WHERE credential_id = $2), 0),
       (SELECT count(*) FROM kaname.audit_outbox
         WHERE tenant_account_id = $3 AND event_payload->>'credential_id' = $2
           AND event_type = 'iam.workload_federation.binding_issued'),
       (SELECT count(*) FROM kaname.federation_invalidation_events
         WHERE account_id = $3 AND object_id = $1 AND kind = 'FEDERATION_BINDING_REVOKED')
`, old.CredentialID, in.CredentialID, account.ID).Scan(
				&oldCredential, &newCredential, &cutoff, &oldRevision, &newRevision, &newAudit, &invalidations,
			))
			require.Equal(t, refused, oldCredential, "old credential remains on refusal")
			require.Equal(t, !refused, newCredential, "new credential only on successful replacement")
			require.Equal(t, !refused, cutoff, "old credential cutoff only on successful replacement")
			if refused {
				require.Equal(t, old.ObjectRevision, oldRevision)
				require.Zero(t, newRevision)
				require.Zero(t, newAudit)
				require.Zero(t, invalidations)
			} else {
				require.Zero(t, oldRevision)
				require.Equal(t, old.ObjectRevision+1, newRevision)
				require.EqualValues(t, 1, newAudit)
				require.EqualValues(t, 1, invalidations)
			}
		})
	}
}
