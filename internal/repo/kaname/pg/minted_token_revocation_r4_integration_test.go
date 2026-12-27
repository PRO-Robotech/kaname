// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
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

func TestIntegration_FederationChainActive_RevocationClassesAndRotation(t *testing.T) {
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
	revRepo := kanamepg.NewMintedTokenRevocationRepo(pool)

	uidA := mustSeedUser(t, ctx, pool, "reva")
	accA := seedAccount(t, ctx, baseRepo, "rev-acc-a", uidA)
	saA := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
	_, err = pool.Exec(ctx, `INSERT INTO kaname.service_accounts (id, account_id, name, enabled) VALUES ($1,$2,'sa-rev-a',true)`,
		string(saA), string(accA.ID))
	require.NoError(t, err)

	_, pemK1 := genES256PEM(t)
	_, pemK2 := genES256PEM(t)

	issuer, pol1, err := wfRepo.CreateIssuerWithPolicy(ctx, workloadfed.ExternalIssuer{
		ID:                "wip_rev_test_01",
		AccountID:         string(accA.ID),
		Name:              "prod-rev",
		Issuer:            "https://oidc.cluster.example/rev",
		Profile:           workloadfed.ProfileKubernetes,
		AssertionAudience: "https://kaname.example/r4/wip_rev_test_01",
	}, workloadfed.IssuerPolicy{
		Version:                  1,
		TrustMode:                workloadfed.TrustModeManagedPush,
		AllowedAlgorithms:        []string{tokenpolicy.AlgES256},
		MaxJWTLifetimeSeconds:    3600,
		MaxAccessTokenTTLSeconds: 300,
	}, string(uidA))
	require.NoError(t, err)

	// Publish gen 1: K1 + K2.
	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 0,
		FreshnessWindow:    30 * time.Minute,
		Actor:              string(uidA),
		Keys: []workloadfed.IssuerKey{
			{ID: "wik_rev_k1", KID: "k1", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK1},
			{ID: "wik_rev_k2", KID: "k2", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK2},
		},
	})
	require.NoError(t, err)

	// Two sibling bindings on the SAME ServiceAccount.
	cred1 := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	cred2 := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	for _, tc := range []struct {
		cid domain.SAOAuthClientID
		sub string
	}{
		{cred1, "system:serviceaccount:payments:backend"},
		{cred2, "system:serviceaccount:payments:report"},
	} {
		_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
			CredentialID:      tc.cid,
			SvaID:             saA,
			CreatedByUserID:   uidA,
			DeclaredAudiences: []string{"https://access.example.invalid"},
			ProviderID:        issuer.ID,
			PolicyVersion:     1,
			PolicyDigest:      pol1.Digest,
			Subject:           tc.sub,
			Actor:             string(uidA),
		})
		require.NoError(t, err)
	}

	ref1K1 := workloadfed.ChainRef{Mode: workloadfed.ModeR4ProviderRef, ProviderID: issuer.ID, PolicyVersion: 1, SourceKeyID: "wik_rev_k1", CredentialID: string(cred1), SvaID: string(saA), AccountID: string(accA.ID)}
	ref2K1 := workloadfed.ChainRef{Mode: workloadfed.ModeR4ProviderRef, ProviderID: issuer.ID, PolicyVersion: 1, SourceKeyID: "wik_rev_k1", CredentialID: string(cred2), SvaID: string(saA), AccountID: string(accA.ID)}
	ref2K2 := workloadfed.ChainRef{Mode: workloadfed.ModeR4ProviderRef, ProviderID: issuer.ID, PolicyVersion: 1, SourceKeyID: "wik_rev_k2", CredentialID: string(cred2), SvaID: string(saA), AccountID: string(accA.ID)}

	// Routine rotation gen 2: remove K1 from snapshot (only K2 active for NEW exchanges).
	// Existing tokens minted from K1 MUST remain active until exp!
	_, err = wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 1,
		FreshnessWindow:    30 * time.Minute,
		Actor:              string(uidA),
		Keys:               []workloadfed.IssuerKey{{ID: "wik_rev_k2", KID: "k2", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemK2}},
	})
	require.NoError(t, err)

	active, err := revRepo.FederationChainActive(ctx, ref1K1)
	require.NoError(t, err)
	require.True(t, active, "routine K1->K2 rotation must preserve existing K1 tokens until exp")

	// Only the active snapshot determines freshness, even for tokens minted
	// with a key from an earlier generation.
	for _, gen := range []int{1, 2} {
		tag, err := pool.Exec(ctx, `
UPDATE kaname.external_issuer_keyset_snapshots
   SET confirmed_at = clock_timestamp() - interval '2 minutes',
       stale_after = clock_timestamp() - interval '1 minute'
 WHERE provider_id = $1 AND policy_version = 1 AND generation = $2`, issuer.ID, gen)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		for _, ref := range []workloadfed.ChainRef{ref1K1, ref2K2} {
			active, err = revRepo.FederationChainActive(ctx, ref)
			require.NoError(t, err)
			require.Equal(t, gen == 1, active, "expired generation %d, key %s", gen, ref.SourceKeyID)
		}
	}
	_, err = pool.Exec(ctx, `
UPDATE kaname.external_issuer_keyset_snapshots
   SET confirmed_at = clock_timestamp(), stale_after = clock_timestamp() + interval '30 minutes'
 WHERE provider_id = $1 AND policy_version = 1 AND generation = 2`, issuer.ID)
	require.NoError(t, err)

	// Revoke cred1 only -> ref1K1 becomes inactive, sibling ref2K1 and ref2K2 remain active.
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saA, cred1, string(uidA), 24*time.Hour)
	require.NoError(t, err)
	active, err = revRepo.FederationChainActive(ctx, ref1K1)
	require.NoError(t, err)
	require.False(t, active)
	active, err = revRepo.FederationChainActive(ctx, ref2K1)
	require.NoError(t, err)
	require.True(t, active)

	// Emergency revoke K1 -> ref2K1 immediately inactive, ref2K2 stays active!
	_, err = wfRepo.RevokeIssuerKey(ctx, "wkr_rev_k1_001", issuer.ID, "wik_rev_k1", "compromised", string(uidA), 24*time.Hour)
	require.NoError(t, err)
	active, err = revRepo.FederationChainActive(ctx, ref2K1)
	require.NoError(t, err)
	require.False(t, active)
	active, err = revRepo.FederationChainActive(ctx, ref2K2)
	require.NoError(t, err)
	require.True(t, active)

	// Disable provider -> ref2K2 becomes inactive!
	_, err = wfRepo.DisableIssuer(ctx, issuer.ID, string(uidA))
	require.NoError(t, err)
	active, err = revRepo.FederationChainActive(ctx, ref2K2)
	require.NoError(t, err)
	require.False(t, active)
}
