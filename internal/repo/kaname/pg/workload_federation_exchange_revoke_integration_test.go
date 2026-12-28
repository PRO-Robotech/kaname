// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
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

// Wait for the actual COMMIT, never the "read committed" in BEGIN.
type providerRevokeCommitBarrier struct{ *stageQueryBarrier }

func (b providerRevokeCommitBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if d.SQL != "commit" {
		return ctx
	}
	return b.stageQueryBarrier.TraceQueryStart(ctx, conn, d)
}

func TestIntegration_WorkloadFederationExchangeRevokeLockOrder(t *testing.T) {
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
	actor := mustSeedUser(t, ctx, pool, "r4-exchange-revoke")
	account := seedAccount(t, ctx, kanamepg.New(pool, nil), "r4-exchange-revoke", actor)
	svaID := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
	_, err = pool.Exec(ctx, `
INSERT INTO kaname.service_accounts (id, account_id, name, enabled)
VALUES ($1, $2, 'r4-lock-fixture', true)`, svaID, account.ID)
	require.NoError(t, err)

	const (
		providerID = "wip_r4_exchange_revoke"
		sourceKey  = "wik_r4_exchange_revoke"
		audience   = "https://access.example.invalid"
	)
	issuer, policy, err := repo.CreateIssuerWithPolicy(ctx, workloadfed.ExternalIssuer{
		ID: providerID, AccountID: string(account.ID), Name: "r4-lock-fixture",
		Issuer: "https://issuer.example.invalid", Profile: workloadfed.ProfileKubernetes,
		AssertionAudience: "https://kaname.example.invalid/r4/lock-fixture",
	}, workloadfed.IssuerPolicy{
		Version: 1, TrustMode: workloadfed.TrustModeManagedPush, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
	}, string(actor))
	require.NoError(t, err)
	_, publicPEM := genES256PEM(t)
	snapshot, err := repo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: issuer.ID, PolicyVersion: policy.Version, ExpectedGeneration: 0,
		FreshnessWindow: 30 * time.Minute, Actor: string(actor),
		Keys: []workloadfed.IssuerKey{{
			ID: sourceKey, KID: "fixture-key", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: publicPEM,
		}},
	})
	require.NoError(t, err)
	require.Len(t, snapshot.Keys, 1)

	issue := func(t *testing.T, ctx context.Context, name string) workloadfed.SubjectBinding {
		t.Helper()
		binding, err := repo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
			CredentialID: domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient)),
			SvaID:        svaID, CreatedByUserID: actor, Name: name, DeclaredAudiences: []string{audience},
			ProviderID: issuer.ID, PolicyVersion: policy.Version, PolicyDigest: policy.Digest,
			Subject: "system:serviceaccount:fixture:" + name, Actor: string(actor),
		})
		require.NoError(t, err)
		return binding
	}
	independent := issue(t, ctx, "independent")

	for _, tc := range []struct {
		name        string
		firstQuery  string
		waitingLock string
		exchangeErr error
		exchanges   int
	}{
		{
			name: "exchange-first", firstQuery: "FROM kaname.federated_subject_bindings",
			waitingLock: "FOR UPDATE", exchanges: 1,
		},
		{
			name: "revoke-first", firstQuery: "commit",
			waitingLock: "FOR KEY SHARE", exchangeErr: workloadfed.ErrChainInactive,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			target := issue(t, ctx, tc.name)
			var now time.Time
			require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now))
			request := func(binding workloadfed.SubjectBinding, jti string) workloadfed.ConfirmExchangeRequest {
				return workloadfed.ConfirmExchangeRequest{
					AccountID: string(account.ID), ProviderID: issuer.ID, PolicyVersion: policy.Version,
					PolicyDigest: policy.Digest, Profile: issuer.Profile, KeysetGeneration: snapshot.Generation,
					SourceKeyID: sourceKey, SourceKeyThumbprint: snapshot.Keys[0].ThumbprintSHA256,
					CredentialID: binding.CredentialID, SvaID: string(svaID),
					SubjectHash: workloadfed.HashSubject(issuer.ID, binding.Subject),
					SubjectIAT:  now.Add(-time.Minute), SubjectEXP: now.Add(10 * time.Minute),
					MintedJTI: jti, RequestedAudience: audience, IssuedAudience: audience,
					ExpiresAt: now.Add(5 * time.Minute),
				}
			}

			firstCfg := pool.Config()
			firstCfg.MaxConns = 1
			gate := stageBarrier(t, tc.firstQuery)
			firstCfg.ConnConfig.Tracer = gate
			if tc.firstQuery == "commit" {
				firstCfg.ConnConfig.Tracer = providerRevokeCommitBarrier{gate}
			}
			firstPool, err := pgxpool.NewWithConfig(ctx, firstCfg)
			require.NoError(t, err)
			t.Cleanup(firstPool.Close)
			secondCfg := pool.Config()
			secondCfg.MaxConns = 1
			secondPool, err := pgxpool.NewWithConfig(ctx, secondCfg)
			require.NoError(t, err)
			t.Cleanup(secondPool.Close)
			var waiterPID int32
			require.NoError(t, secondPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&waiterPID))
			firstRepo := kanamepg.NewWorkloadFederationRepo(firstPool)
			secondRepo := kanamepg.NewWorkloadFederationRepo(secondPool)
			confirm := func(ctx context.Context, r *kanamepg.WorkloadFederationRepo) error {
				return r.ConfirmExchangeAndAudit(ctx, request(target, tc.name))
			}
			revoke := func(ctx context.Context, r *kanamepg.WorkloadFederationRepo) error {
				_, err := r.RevokeProviderRefBinding(ctx, svaID, domain.SAOAuthClientID(target.CredentialID), string(actor), time.Hour)
				return err
			}

			// In the exchange-first case, hold at the boundary between the
			// credential and binding locks. In the revoke-first case, hold
			// the deleted rows and all revoke effects just before commit.
			first, second := confirm, revoke
			if tc.exchangeErr != nil {
				first, second = revoke, confirm
			}
			firstDone := lifecycleAsync(t, ctx, func(ctx context.Context) error { return first(ctx, firstRepo) })
			select {
			case <-gate.reached:
			case err := <-firstDone:
				t.Fatalf("first command completed before its transaction barrier: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			secondDone := lifecycleAsync(t, ctx, func(ctx context.Context) error { return second(ctx, secondRepo) })
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var waiting bool
				err := pool.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM pg_catalog.pg_stat_activity
     WHERE pid = $1 AND $2 = ANY (pg_catalog.pg_blocking_pids(pid))
       AND position('FROM kaname.service_account_oauth_clients' IN query) > 0
       AND position($3 IN query) > 0
)`, waiterPID, int32(gate.pid.Load()), tc.waitingLock).Scan(&waiting)
				require.NoError(c, err)
				require.True(c, waiting, "second command waits at the credential lock held by the first")
			}, 5*time.Second, 10*time.Millisecond)
			var writeLocks int
			require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*) FROM pg_catalog.pg_locks
 WHERE pid IN ($1, $2) AND locktype = 'relation'
   AND relation = 'kaname.service_account_oauth_clients'::regclass
   AND mode = 'RowExclusiveLock' AND granted
`, int32(gate.pid.Load()), waiterPID).Scan(&writeLocks))
			require.Equal(t, 2, writeLocks, "both transactions reserve the credential table write mode before row contention")

			assertEffects := func(revoked bool, exchanges, revokes int) {
				t.Helper()
				var credentialExists, bindingExists, fenced, cutoff bool
				var exchangeAudit, revokeAudit, invalidations int
				require.NoError(t, pool.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM kaname.service_account_oauth_clients WHERE id = $1),
       EXISTS (SELECT FROM kaname.federated_subject_bindings WHERE credential_id = $1),
       EXISTS (SELECT FROM kaname.federation_subject_fences
                WHERE provider_id = $2 AND subject = $3 AND previous_sva_id = $4),
       EXISTS (SELECT FROM kaname.minted_token_revocations WHERE subject = $1),
       (SELECT count(*) FROM kaname.audit_outbox
         WHERE tenant_account_id = $5 AND event_payload->>'credential_id' = $1
           AND event_type = 'iam.workload_federation.token_exchanged'),
       (SELECT count(*) FROM kaname.audit_outbox
         WHERE tenant_account_id = $5 AND event_payload->>'credential_id' = $1
           AND event_payload->>'actor' = $7
           AND event_type = 'iam.workload_federation.binding_revoked'),
       (SELECT count(*) FROM kaname.federation_invalidation_events
         WHERE account_id = $5 AND object_id = $1 AND object_revision = $6
           AND kind = 'FEDERATION_BINDING_REVOKED')
`, target.CredentialID, issuer.ID, target.Subject, svaID, account.ID, target.ObjectRevision+1, actor).Scan(
					&credentialExists, &bindingExists, &fenced, &cutoff, &exchangeAudit, &revokeAudit, &invalidations,
				))
				require.Equal(t, !revoked, credentialExists)
				require.Equal(t, !revoked, bindingExists)
				require.Equal(t, revoked, fenced)
				require.Equal(t, revoked, cutoff)
				require.Equal(t, exchanges, exchangeAudit)
				require.Equal(t, revokes, revokeAudit)
				require.Equal(t, revokes, invalidations)
			}

			// A different credential sharing the account, issuer and service
			// account still commits while the two target commands overlap.
			independentJTI := tc.name + "-independent"
			require.NoError(t, repo.ConfirmExchangeAndAudit(ctx, request(independent, independentJTI)))
			var independentAudits int
			require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type = 'iam.workload_federation.token_exchanged'
   AND tenant_account_id = $1 AND event_payload->>'jti' = $2
`, account.ID, independentJTI).Scan(&independentAudits))
			require.Equal(t, 1, independentAudits)
			assertEffects(false, 0, 0)

			gate.releaseStage()
			require.NoError(t, lifecycleResult(t, ctx, firstDone))
			require.ErrorIs(t, lifecycleResult(t, ctx, secondDone), tc.exchangeErr)
			require.ErrorIs(t, repo.ConfirmExchangeAndAudit(ctx, request(target, tc.name+"-after-revoke")), workloadfed.ErrChainInactive)
			assertEffects(true, tc.exchanges, 1)
			require.NoError(t, repo.ConfirmExchangeAndAudit(ctx, request(independent, independentJTI+"-after-revoke")))
		})
	}
}
