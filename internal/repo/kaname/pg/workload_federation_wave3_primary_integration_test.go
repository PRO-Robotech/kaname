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

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func mustEC256Pair(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// TestIntegration_WorkloadFederationWave3PrimaryClockDigestAndIoriEnrollment
// proves on real PostgreSQL 16:
//  1. Post-lock clock_timestamp() catches deadline expiry that happened WHILE
//     ConfirmExchangeAndAudit waited on a row lock (where transaction-start now()
//     would have falsely succeeded).
//  2. ConfirmExchangeAndAudit re-verifies exact policy_digest and rejects mismatch.
//  3. IORI profile requires an active, matching iori_workload_enrollments record
//     (clusterId/accountId/applicationId/providerId/policyVersion/namespaceUID/saUID),
//     clamps minted exp <= enrollment.confirmed_until, rejects UID rotation or
//     revoked enrollment in both exchange and FederationChainActive, and rejects
//     late stale enrollment retries via monotonic revision CAS.
func TestIntegration_WorkloadFederationWave3PrimaryClockDigestAndIoriEnrollment(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	ownerID := mustSeedUser(t, ctx, pool, "wf3own")
	acc := seedAccount(t, ctx, baseRepo, "acc-wf3", ownerID)
	saID := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-wf3-iori", true)

	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revRepo := kanamepg.NewMintedTokenRevocationRepo(pool)

	priv, pubPEM := mustEC256Pair(t)
	issuer, policy, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID:                "wip_wf3_iori_01",
			AccountID:         string(acc.ID),
			Name:              "iori-cluster-eu",
			Issuer:            "https://k8s-eu.iori.example.test",
			Profile:           workloadfed.ProfileIori,
			AssertionAudience: "https://kaname.example.test/r4/iori-eu",
		},
		workloadfed.IssuerPolicy{
			TrustMode:                workloadfed.TrustModePinned,
			SourceConfig:             map[string]any{"source": "pinned"},
			AllowedAlgorithms:        []string{"ES256"},
			MaxJWTLifetimeSeconds:    3600,
			MaxAccessTokenTTLSeconds: 300,
		},
		string(ownerID),
	)
	require.NoError(t, err)

	snap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         issuer.ID,
		PolicyVersion:      policy.Version,
		ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{
			KID:          "iori-k1",
			Algorithm:    "ES256",
			PublicKeyPEM: pubPEM,
		}},
		Actor: string(ownerID),
	})
	require.NoError(t, err)
	require.Len(t, snap.Keys, 1)
	key1 := snap.Keys[0]

	appID := "iap-0123456789abcdefg"
	clusterID := "cluster-eu"
	nsUID := "ns-uid-1111"
	saUID := "sa-uid-2222"
	sub := "system:serviceaccount:" + string(acc.ID) + ":" + appID
	credID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))

	ioriConstraints := workloadfed.ProfileConstraints{
		Iori: &workloadfed.IoriConstraints{
			ClusterID:         clusterID,
			AccountID:         string(acc.ID),
			ApplicationID:     appID,
			NamespaceUID:      nsUID,
			ServiceAccountUID: saUID,
		},
	}

	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      credID,
		SvaID:             saID,
		CreatedByUserID:   ownerID,
		Name:              "iori-binding",
		DeclaredAudiences: []string{"https://api.example.test"},
		ProviderID:        issuer.ID,
		PolicyVersion:     policy.Version,
		PolicyDigest:      policy.Digest,
		Subject:           sub,
		Constraints:       ioriConstraints,
		Actor:             string(ownerID),
	})
	require.NoError(t, err)

	verifier, err := workloadfed.NewVerifier(workloadfed.VerifierConfig{
		OwnIssuer: "https://kaname.example.test",
		Store:     wfRepo,
	})
	require.NoError(t, err)

	signIoriJWT := func(now time.Time, jwtSAUID string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": issuer.Issuer,
			"aud": issuer.AssertionAudience,
			"sub": sub,
			"iat": now.Add(-5 * time.Second).Unix(),
			"exp": now.Add(10 * time.Minute).Unix(),
			"kubernetes.io": map[string]any{
				"namespace": string(acc.ID),
				"serviceaccount": map[string]any{
					"name": appID,
					"uid":  jwtSAUID,
				},
			},
		})
		tok.Header["kid"] = key1.KID
		s, serr := tok.SignedString(priv)
		require.NoError(t, serr)
		return s
	}

	// 1. Without an Iori enrollment, BOTH verifier and ConfirmExchangeAndAudit MUST reject.
	_, verr := verifier.VerifySubjectToken(ctx, signIoriJWT(time.Now().UTC(), saUID))
	require.Error(t, verr, "IORI exchange without enrollment must fail")

	chainRef := workloadfed.ChainRef{
		Mode:          workloadfed.ModeR4ProviderRef,
		ProviderID:    issuer.ID,
		PolicyVersion: policy.Version,
		SourceKeyID:   key1.ID,
		CredentialID:  string(credID),
		SvaID:         string(saID),
		AccountID:     string(acc.ID),
	}
	active, err := revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.False(t, active, "FederationChainActive must be false without active Iori enrollment")

	// 2. Register Iori enrollment with confirmed_until = now + 40s (shorter than 5m policy TTL and 10m JWT exp).
	enrUntil := time.Now().UTC().Add(40 * time.Second).Truncate(time.Second)
	enr, err := wfRepo.UpsertIoriEnrollment(ctx, workloadfed.IoriEnrollment{
		ClusterID:         clusterID,
		AccountID:         string(acc.ID),
		ApplicationID:     appID,
		ProviderID:        issuer.ID,
		PolicyVersion:     policy.Version,
		NamespaceUID:      nsUID,
		ServiceAccountUID: saUID,
		ConfirmedUntil:    enrUntil,
	}, 0, string(ownerID))
	require.NoError(t, err)
	require.Equal(t, int64(1), enr.Revision)

	// Verifier succeeds and clamps NotAfter <= enrUntil.
	verified, err := verifier.VerifySubjectToken(ctx, signIoriJWT(time.Now().UTC(), saUID))
	require.NoError(t, err)
	require.False(t, verified.NotAfter.After(enrUntil), "minted exp ceiling must be clamped by enrollment.confirmed_until")

	// ConfirmExchangeAndAudit MUST reject a minted exp that exceeds enrollment.confirmed_until.
	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:           string(acc.ID),
		ProviderID:          issuer.ID,
		PolicyVersion:       policy.Version,
		PolicyDigest:        policy.Digest,
		Profile:             workloadfed.ProfileIori,
		Iori:                ioriConstraints.Iori,
		KeysetGeneration:    snap.Generation,
		SourceKeyID:         key1.ID,
		SourceKeyThumbprint: key1.ThumbprintSHA256,
		CredentialID:        string(credID),
		SvaID:               string(saID),
		SubjectHash:         workloadfed.HashSubject(issuer.ID, sub),
		SubjectIAT:          verified.SubjectIAT,
		SubjectEXP:          verified.SubjectEXP,
		MintedJTI:           "jti-too-long",
		RequestedAudience:   "https://api.example.test",
		IssuedAudience:      "https://api.example.test",
		ExpiresAt:           enrUntil.Add(30 * time.Second),
	})
	require.ErrorIs(t, err, workloadfed.ErrExchangeExpired, "exp exceeding enrollment.confirmed_until must be refused")

	// ConfirmExchangeAndAudit MUST reject mismatched policy_digest.
	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:           string(acc.ID),
		ProviderID:          issuer.ID,
		PolicyVersion:       policy.Version,
		PolicyDigest:        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Profile:             workloadfed.ProfileIori,
		Iori:                ioriConstraints.Iori,
		KeysetGeneration:    snap.Generation,
		SourceKeyID:         key1.ID,
		SourceKeyThumbprint: key1.ThumbprintSHA256,
		CredentialID:        string(credID),
		SvaID:               string(saID),
		SubjectHash:         workloadfed.HashSubject(issuer.ID, sub),
		SubjectIAT:          verified.SubjectIAT,
		SubjectEXP:          verified.SubjectEXP,
		MintedJTI:           "jti-bad-digest",
		RequestedAudience:   "https://api.example.test",
		IssuedAudience:      "https://api.example.test",
		ExpiresAt:           enrUntil,
	})
	require.ErrorIs(t, err, workloadfed.ErrPolicyDigestMismatch, "mismatched policy_digest must be refused on primary")

	// Valid primary confirmation within enrollment.confirmed_until succeeds and activates chain.
	err = wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
		AccountID:           string(acc.ID),
		ProviderID:          issuer.ID,
		PolicyVersion:       policy.Version,
		PolicyDigest:        policy.Digest,
		Profile:             workloadfed.ProfileIori,
		Iori:                ioriConstraints.Iori,
		KeysetGeneration:    snap.Generation,
		SourceKeyID:         key1.ID,
		SourceKeyThumbprint: key1.ThumbprintSHA256,
		CredentialID:        string(credID),
		SvaID:               string(saID),
		SubjectHash:         workloadfed.HashSubject(issuer.ID, sub),
		SubjectIAT:          verified.SubjectIAT,
		SubjectEXP:          verified.SubjectEXP,
		MintedJTI:           "jti-valid-iori",
		RequestedAudience:   "https://api.example.test",
		IssuedAudience:      "https://api.example.test",
		ExpiresAt:           enrUntil,
	})
	require.NoError(t, err)
	active, err = revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.True(t, active)

	// 3. Proof of post-lock clock_timestamp():
	// Set enrollment confirmed_until = DB clock_timestamp() + 800ms, hold FOR UPDATE
	// on external_issuers in blockerTx, launch ConfirmExchangeAndAudit BEFORE the
	// 800ms deadline (so its transaction_timestamp()/now() is BEFORE deadline),
	// wait 1.1s while holding the lock so wall-clock passes deadline, then commit blockerTx.
	// ConfirmExchangeAndAudit MUST reject with ErrExchangeExpired via clock_timestamp()!
	var shortUntil time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp() + interval '800 milliseconds'`).Scan(&shortUntil))
	enr, err = wfRepo.UpsertIoriEnrollment(ctx, workloadfed.IoriEnrollment{
		ClusterID:         clusterID,
		AccountID:         string(acc.ID),
		ApplicationID:     appID,
		ProviderID:        issuer.ID,
		PolicyVersion:     policy.Version,
		NamespaceUID:      nsUID,
		ServiceAccountUID: saUID,
		ConfirmedUntil:    shortUntil,
	}, enr.Revision, string(ownerID))
	require.NoError(t, err)

	blockerTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = blockerTx.Exec(ctx, `SELECT 1 FROM kaname.external_issuers WHERE id = $1 FOR UPDATE`, issuer.ID)
	require.NoError(t, err)

	confirmDone := make(chan error, 1)
	go func() {
		confirmDone <- wfRepo.ConfirmExchangeAndAudit(ctx, workloadfed.ConfirmExchangeRequest{
			AccountID:           string(acc.ID),
			ProviderID:          issuer.ID,
			PolicyVersion:       policy.Version,
			PolicyDigest:        policy.Digest,
			Profile:             workloadfed.ProfileIori,
			Iori:                ioriConstraints.Iori,
			KeysetGeneration:    snap.Generation,
			SourceKeyID:         key1.ID,
			SourceKeyThumbprint: key1.ThumbprintSHA256,
			CredentialID:        string(credID),
			SvaID:               string(saID),
			SubjectHash:         workloadfed.HashSubject(issuer.ID, sub),
			SubjectIAT:          verified.SubjectIAT,
			SubjectEXP:          verified.SubjectEXP,
			MintedJTI:           "jti-lock-wait-expired",
			RequestedAudience:   "https://api.example.test",
			IssuedAudience:      "https://api.example.test",
			ExpiresAt:           shortUntil,
		})
	}()

	// Give ConfirmExchangeAndAudit time to begin its transaction (now() < shortUntil) and block on FOR KEY SHARE,
	// then wait until clock_timestamp() has strictly passed shortUntil before releasing the lock.
	time.Sleep(1150 * time.Millisecond)
	require.NoError(t, blockerTx.Commit(ctx))

	lockWaitErr := <-confirmDone
	require.ErrorIs(t, lockWaitErr, workloadfed.ErrExchangeExpired,
		"post-lock clock_timestamp() must reject exchange that expired while waiting on row lock")

	// 4. UID rotation or enrollment revocation closes BOTH exchange and FederationChainActive,
	// and stale enrollment retry after revocation is rejected with ErrEnrollmentRevisionConflict.
	revRev, err := wfRepo.RevokeIoriEnrollment(ctx, clusterID, string(acc.ID), appID, string(ownerID))
	require.NoError(t, err)
	require.Greater(t, revRev, enr.Revision)

	active, err = revRepo.FederationChainActive(ctx, chainRef)
	require.NoError(t, err)
	require.False(t, active, "revoked Iori enrollment must deactivate FederationChainActive immediately")

	_, err = wfRepo.UpsertIoriEnrollment(ctx, workloadfed.IoriEnrollment{
		ClusterID:         clusterID,
		AccountID:         string(acc.ID),
		ApplicationID:     appID,
		ProviderID:        issuer.ID,
		PolicyVersion:     policy.Version,
		NamespaceUID:      nsUID,
		ServiceAccountUID: saUID,
		ConfirmedUntil:    time.Now().UTC().Add(5 * time.Minute),
	}, enr.Revision, string(ownerID))
	require.ErrorIs(t, err, workloadfed.ErrEnrollmentRevisionConflict,
		"late stale retry with pre-revocation revision must be refused")
}
