// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func genES256PEM(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestIntegration_WorkloadFederationRepoLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)

	uidA := mustSeedUser(t, ctx, pool, "wfra")
	accA := seedAccount(t, ctx, baseRepo, "wfr-acc-a", uidA)
	saA1 := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
	saA2 := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
	_, err = pool.Exec(ctx, `INSERT INTO kaname.service_accounts (id, account_id, name, enabled) VALUES ($1,$2,'sa-a1',true), ($3,$2,'sa-a2',true)`,
		string(saA1), string(accA.ID), string(saA2))
	require.NoError(t, err)

	_, pemK1 := genES256PEM(t)
	_, pemK2 := genES256PEM(t)

	// 1. Create issuer + policy v1.
	issuer, pol1, err := wfRepo.CreateIssuerWithPolicy(ctx, workloadfed.ExternalIssuer{
		ID:                "wip_pg_repo_test_01",
		AccountID:         string(accA.ID),
		Name:              "prod-eu",
		Issuer:            "https://oidc.cluster.example/prod-eu",
		Profile:           workloadfed.ProfileKubernetes,
		AssertionAudience: "https://kaname.example/r4/wip_pg_repo_test_01",
	}, workloadfed.IssuerPolicy{
		Version:                  1,
		TrustMode:                workloadfed.TrustModeManagedPush,
		AllowedAlgorithms:        []string{tokenpolicy.AlgES256},
		MaxJWTLifetimeSeconds:    3600,
		MaxAccessTokenTTLSeconds: 300,
	}, string(uidA))
	require.NoError(t, err)
	require.Equal(t, workloadfed.IssuerStatePendingKeys, issuer.State)

	// 2. Publish snapshot gen 1 with K1 + K2 (transitions PENDING_KEYS -> ACTIVE).
	snap1, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 0,
		FreshnessWindow:    30 * time.Minute,
		Actor:              string(uidA),
		Keys: []workloadfed.IssuerKey{
			{ID: "wik_pg_k1_0001", KID: "k1", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK1},
			{ID: "wik_pg_k2_0002", KID: "k2", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK2},
		},
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), snap1.Generation)

	// Stale expected generation must fail CAS.
	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 0,
		Actor:              string(uidA),
		Keys:               []workloadfed.IssuerKey{{ID: "wik_pg_k2_0002", KID: "k2", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK2}},
	})
	require.ErrorIs(t, err, workloadfed.ErrGenerationConflict)

	// 3. Issue PROVIDER_REF binding to saA1.
	cred1 := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	binding1, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      cred1,
		SvaID:             saA1,
		CreatedByUserID:   uidA,
		Name:              "payments-backend",
		DeclaredAudiences: []string{"https://access.example.invalid"},
		ProviderID:        issuer.ID,
		PolicyVersion:     1,
		PolicyDigest:      pol1.Digest,
		Subject:           "system:serviceaccount:payments:backend",
		Actor:             string(uidA),
	})
	require.NoError(t, err)
	require.Equal(t, string(cred1), binding1.CredentialID)

	// 4. Confirm exchange on primary PG and verify audit_outbox recorded with real tenant_account_id.
	now := time.Now().UTC()
	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:           string(accA.ID),
		ProviderID:          issuer.ID,
		PolicyVersion:       1,
		KeysetGeneration:    1,
		SourceKeyID:         "wik_pg_k1_0001",
		SourceKeyThumbprint: snap1.Keys[0].ThumbprintSHA256,
		CredentialID:        string(cred1),
		SvaID:               string(saA1),
		SubjectHash:         workloadfed.HashSubject(issuer.ID, binding1.Subject),
		SubjectIAT:          now.Add(-10 * time.Second),
		SubjectEXP:          now.Add(10 * time.Minute),
		MintedJTI:           "jti-r4-test-1",
		RequestedAudience:   "https://access.example.invalid",
		IssuedAudience:      "https://access.example.invalid",
		ExpiresAt:           now.Add(5 * time.Minute),
	})
	require.NoError(t, err)

	var auditTenant string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT tenant_account_id FROM kaname.audit_outbox WHERE event_type = 'iam.workload_federation.token_exchanged' AND event_payload->>'jti' = 'jti-r4-test-1'`).Scan(&auditTenant))
	require.Equal(t, string(accA.ID), auditTenant)

	// 5. Emergency revoke K1: blocks confirm AND rejects re-publishing K1 material under a different kid!
	_, err = wfRepo.RevokeIssuerKey(ctx, "wkr_pg_k1_0001", issuer.ID, "wik_pg_k1_0001", "compromised", string(uidA), 24*time.Hour)
	require.NoError(t, err)

	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:        string(accA.ID),
		ProviderID:       issuer.ID,
		PolicyVersion:    1,
		KeysetGeneration: 1,
		SourceKeyID:      "wik_pg_k1_0001",
		CredentialID:     string(cred1),
		SvaID:            string(saA1),
		SubjectHash:      workloadfed.HashSubject(issuer.ID, binding1.Subject),
		SubjectIAT:       now.Add(-5 * time.Second),
		SubjectEXP:       now.Add(10 * time.Minute),
		MintedJTI:        "jti-r4-test-blocked-k1",
		IssuedAudience:   "https://access.example.invalid",
		ExpiresAt:        now.Add(5 * time.Minute),
	})
	require.ErrorIs(t, err, workloadfed.ErrKeyMaterialRevoked)

	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 1,
		Actor:              string(uidA),
		Keys: []workloadfed.IssuerKey{
			{ID: "wik_pg_k1_reborn", KID: "k1-new-kid", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK1},
		},
	})
	require.ErrorIs(t, err, workloadfed.ErrKeyMaterialRevoked)

	// 6. Revoke binding1 -> writes reassignment fence; re-binding to saA2 rejects pre-fence iat.
	fence, err := wfRepo.RevokeProviderRefBinding(ctx, saA1, cred1, string(uidA), 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, string(saA1), fence.PreviousSvaID)

	cred2 := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      cred2,
		SvaID:             saA2,
		CreatedByUserID:   uidA,
		Name:              "payments-backend-rebound",
		DeclaredAudiences: []string{"https://access.example.invalid"},
		ProviderID:        issuer.ID,
		PolicyVersion:     1,
		PolicyDigest:      pol1.Digest,
		Subject:           "system:serviceaccount:payments:backend",
		Actor:             string(uidA),
	})
	require.NoError(t, err)

	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:        string(accA.ID),
		ProviderID:       issuer.ID,
		PolicyVersion:    1,
		KeysetGeneration: 1,
		SourceKeyID:      "wik_pg_k2_0002",
		CredentialID:     string(cred2),
		SvaID:            string(saA2),
		SubjectHash:      workloadfed.HashSubject(issuer.ID, binding1.Subject),
		SubjectIAT:       fence.MinIAT.Add(-1 * time.Second),
		SubjectEXP:       time.Now().UTC().Add(10 * time.Minute),
		MintedJTI:        "jti-r4-test-fenced",
		IssuedAudience:   "https://access.example.invalid",
		ExpiresAt:        time.Now().UTC().Add(5 * time.Minute),
	})
	require.ErrorIs(t, err, workloadfed.ErrReassignmentFenced)

	// Fresh iat strictly after fence succeeds!
	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:        string(accA.ID),
		ProviderID:       issuer.ID,
		PolicyVersion:    1,
		KeysetGeneration: 1,
		SourceKeyID:      "wik_pg_k2_0002",
		CredentialID:     string(cred2),
		SvaID:            string(saA2),
		SubjectHash:      workloadfed.HashSubject(issuer.ID, binding1.Subject),
		SubjectIAT:       fence.MinIAT.Add(2 * time.Second),
		SubjectEXP:       time.Now().UTC().Add(10 * time.Minute),
		MintedJTI:        "jti-r4-test-after-fence",
		IssuedAudience:   "https://access.example.invalid",
		ExpiresAt:        time.Now().UTC().Add(5 * time.Minute),
	})
	require.NoError(t, err)
}
