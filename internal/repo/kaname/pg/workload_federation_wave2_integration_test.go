// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type pgTestSIEMSink struct {
	received []auditdelivery.Record
	failOnce bool
}

func (s *pgTestSIEMSink) DeliverBatch(_ context.Context, records []auditdelivery.Record) (auditdelivery.BatchReceipt, error) {
	if s.failOnce {
		s.failOnce = false
		return auditdelivery.BatchReceipt{}, errors.New("simulated SIEM outage")
	}
	acked := make(map[string]auditdelivery.DeliveryReceipt, len(records))
	now := time.Now().UTC()
	for _, r := range records {
		s.received = append(s.received, r)
		csum, err := auditdelivery.ComputeEventChecksumSHA256(r)
		if err != nil {
			return auditdelivery.BatchReceipt{}, err
		}
		acked[r.EventID] = auditdelivery.DeliveryReceipt{
			Sink:           auditdelivery.DefaultSIEMSinkName,
			Stream:         "kaname-iam-audit-v1",
			ReceiptID:      "pgtest-rcpt-" + r.EventID,
			ChecksumSHA256: csum,
			AcknowledgedAt: now,
		}
	}
	return auditdelivery.BatchReceipt{Acknowledged: acked}, nil
}

func TestIntegration_WorkloadFederationWave2EndToEnd(t *testing.T) {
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

	uid := mustSeedUser(t, ctx, pool, "wfw2")
	acc := seedAccount(t, ctx, baseRepo, "wfw2-acc", uid)
	saID := domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount))
	_, err = pool.Exec(ctx, `INSERT INTO kaname.service_accounts (id, account_id, name, enabled) VALUES ($1,$2,'sa-w2',true)`,
		string(saID), string(acc.ID))
	require.NoError(t, err)

	_, pemK1 := genES256PEM(t)
	_, pemK2 := genES256PEM(t)

	// 1. Create OIDC_JWKS issuer via CreateIssuerWithInitialKeys (auto-generates wip_ ID).
	iss, pol1, err := wfRepo.CreateIssuerWithInitialKeys(ctx,
		workloadfed.ExternalIssuer{
			AccountID: string(acc.ID),
			Name:      "oidc-w2",
			Issuer:    "https://oidc-w2.example.com",
			Profile:   workloadfed.ProfileKubernetes,
		},
		workloadfed.IssuerPolicy{
			AccountID:         string(acc.ID),
			Version:           1,
			TrustMode:         workloadfed.TrustModeOIDCJWKS,
			SourceConfig:      map[string]any{"discovery_url": "https://oidc-w2.example.com/.well-known/openid-configuration"},
			AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		},
		nil,
		string(uid),
	)
	require.NoError(t, err)
	require.Equal(t, workloadfed.IssuerStatePendingKeys, iss.State)
	require.Equal(t, "v1", iss.ETag)

	// 2. ListActiveOIDCPolicies finds the new OIDC policy.
	oidcTargets, err := wfRepo.ListActiveOIDCPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, oidcTargets, 1)
	require.Equal(t, iss.ID, oidcTargets[0].ProviderID)

	// 3. PublishKeysetSnapshotIdempotent with empty key ID auto-assigns wik_ ID,
	//    and exact replay returns idempotentReplay=true WITHOUT extending stale_after.
	snap1, replay1, err := wfRepo.PublishKeysetSnapshotIdempotent(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         iss.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 0,
		FreshnessWindow:    30 * time.Minute,
		Actor:              string(uid),
		Keys: []workloadfed.IssuerKey{{
			KID:          "kid-auto-1",
			Algorithm:    tokenpolicy.AlgES256,
			PublicKeyPEM: pemK1,
		}},
	})
	require.NoError(t, err)
	require.False(t, replay1)
	require.Equal(t, int64(1), snap1.Generation)
	require.NotNil(t, snap1.StaleAfter)

	snapReplay, replay2, err := wfRepo.PublishKeysetSnapshotIdempotent(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         iss.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 0,
		FreshnessWindow:    60 * time.Minute,
		Actor:              string(uid),
		Keys: []workloadfed.IssuerKey{{
			KID:          "kid-auto-1",
			Algorithm:    tokenpolicy.AlgES256,
			PublicKeyPEM: pemK1,
		}},
	})
	require.NoError(t, err)
	require.True(t, replay2)
	require.True(t, snapReplay.StaleAfter.Equal(*snap1.StaleAfter), "idempotent replay must not extend stale_after")

	// Different keyset on same generation fails with ErrGenerationConflict.
	_, _, err = wfRepo.PublishKeysetSnapshotIdempotent(ctx, kanamepg.PublishKeysetInput{
		ProviderID:         iss.ID,
		PolicyVersion:      1,
		ExpectedGeneration: 0,
		FreshnessWindow:    30 * time.Minute,
		Actor:              string(uid),
		Keys: []workloadfed.IssuerKey{{
			KID:          "kid-auto-2",
			Algorithm:    tokenpolicy.AlgES256,
			PublicKeyPEM: pemK2,
		}},
	})
	require.ErrorIs(t, err, workloadfed.ErrGenerationConflict)

	// 4. RefreshSnapshotFreshness advances stale_after on conditional 304 without bumping generation.
	refreshed, err := wfRepo.RefreshSnapshotFreshness(ctx, iss.ID, 1, 1, 45*time.Minute, "system:oidc_jwks_sync")
	require.NoError(t, err)
	require.Equal(t, int64(1), refreshed.Generation)
	require.True(t, refreshed.StaleAfter.After(*snap1.StaleAfter))

	status, err := wfRepo.GetKeysetStatus(ctx, iss.ID, 1)
	require.NoError(t, err)
	require.Equal(t, int64(1), status.ActiveGeneration)
	require.Equal(t, 1, status.KeyCount)

	// 5. Issue a PROVIDER_REF binding, enrich list, and test ExpiredCredentialReclaimer fencing!
	credID := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
	_, err = wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
		CredentialID:      credID,
		SvaID:             saID,
		CreatedByUserID:   uid,
		Name:              "expiring-w2",
		DeclaredAudiences: []string{"https://api.kacho.internal"},
		ProviderID:        iss.ID,
		PolicyVersion:     pol1.Version,
		PolicyDigest:      pol1.Digest,
		Subject:           "system:serviceaccount:prod:job",
		Actor:             string(uid),
	})
	require.NoError(t, err)

	isRef, err := wfRepo.IsProviderRefCredential(ctx, saID, credID)
	require.NoError(t, err)
	require.True(t, isRef)

	bySA, err := wfRepo.GetSubjectBindingsBySA(ctx, saID)
	require.NoError(t, err)
	require.Contains(t, bySA, string(credID))

	// Retire while ACTIVE and with active binding fails ErrRetirePrecondition.
	_, err = wfRepo.RetireIssuerWithETag(ctx, iss.ID, string(acc.ID), "v1", string(uid))
	require.ErrorIs(t, err, workloadfed.ErrRetirePrecondition)

	// Backdate credential expiry so ExpiredCredentialReclaimer reclaims it.
	_, err = pool.Exec(ctx, `
UPDATE kaname.service_account_oauth_clients
   SET created_at = now() - interval '3 hours',
       expires_at = now() - interval '2 hours'
 WHERE id = $1`, string(credID))
	require.NoError(t, err)

	reclaimer := kanamepg.NewExpiredCredentialReclaimer(pool, "kaname")
	recRes, err := reclaimer.ReclaimExpiredCredentials(ctx, kanamepg.ExpiredCredentialReclaimSpec{
		MinDelay:  5 * time.Minute,
		Grace:     30 * time.Minute,
		BatchSize: 50,
	})
	require.NoError(t, err)
	require.Equal(t, 1, recRes.Reclaimed)

	// Verify fence and invalidation event were recorded by ExpiredCredentialReclaimer!
	var fenceCount int
	require.NoError(t, pool.QueryRow(ctx, `
SELECT count(*) FROM kaname.federation_subject_fences
 WHERE provider_id = $1 AND subject = $2`, iss.ID, "system:serviceaccount:prod:job").Scan(&fenceCount))
	require.Equal(t, 1, fenceCount)

	// 6. ETag lifecycle: PreparePolicy (v1 -> v2, stale ETag rejected), Disable, Retire, CountNonRetiredIssuers=0.
	issV2, pol2, err := wfRepo.PreparePolicyWithETag(ctx, workloadfed.IssuerPolicy{
		ProviderID:        iss.ID,
		AccountID:         string(acc.ID),
		TrustMode:         workloadfed.TrustModeOIDCJWKS,
		SourceConfig:      map[string]any{"discovery_url": "https://oidc-w2.example.com/.well-known/openid-configuration"},
		AllowedAlgorithms: []string{tokenpolicy.AlgES256},
	}, "v1", nil, string(uid))
	require.NoError(t, err)
	require.Equal(t, int64(2), pol2.Version)
	require.NotEqual(t, iss.ETag, issV2.ETag)

	_, err = wfRepo.DisableIssuerWithETag(ctx, iss.ID, string(acc.ID), "v1", string(uid))
	require.ErrorIs(t, err, workloadfed.ErrETagMismatch)

	issDis, err := wfRepo.DisableIssuerWithETag(ctx, iss.ID, string(acc.ID), issV2.ETag, string(uid))
	require.NoError(t, err)
	require.Equal(t, workloadfed.IssuerStateDisabled, issDis.State)

	nonRetBefore, err := wfRepo.CountNonRetiredIssuers(ctx, string(acc.ID))
	require.NoError(t, err)
	require.Equal(t, int64(1), nonRetBefore)

	issRet, err := wfRepo.RetireIssuerWithETag(ctx, iss.ID, string(acc.ID), issDis.ETag, string(uid))
	require.NoError(t, err)
	require.Equal(t, workloadfed.IssuerStateRetired, issRet.State)

	nonRetAfter, err := wfRepo.CountNonRetiredIssuers(ctx, string(acc.ID))
	require.NoError(t, err)
	require.Equal(t, int64(0), nonRetAfter)

	// ListExternalIssuers returns full details + 2 policies.
	listed, _, err := wfRepo.ListExternalIssuers(ctx, string(acc.ID), "", 50, "")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Len(t, listed[0].Policies, 2)

	// ListInvalidationEventsAfter returns monotonic cursor events.
	invEvents, err := wfRepo.ListInvalidationEventsAfter(ctx, 0, 100)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(invEvents), 3)

	// 7. E05 PGOutboxStore + Shipper delivers ALL committed audit_outbox rows
	//    via kaname.audit_outbox_sink_deliveries EVEN AFTER the built-in log
	//    shipper marks kaname.audit_outbox.status = 'sent', and survives an
	//    outage + retry with DB clock_timestamp() alignment (ADR-0006, FR-IAM-24).
	_, err = pool.Exec(ctx, `UPDATE kaname.audit_outbox SET status = 'sent', sent_at = clock_timestamp()`)
	require.NoError(t, err)

	pgStore := auditdelivery.NewPGOutboxStore(pool)
	sink := &pgTestSIEMSink{failOnce: true}
	shipper, err := auditdelivery.NewShipper(auditdelivery.ShipperConfig{
		Store:       pgStore,
		Sink:        sink,
		BatchSize:   100,
		BaseBackoff: 5 * time.Millisecond,
		MaxBackoff:  20 * time.Millisecond,
	})
	require.NoError(t, err)

	dbNow, err := pgStore.Now(ctx)
	require.NoError(t, err)
	expectedBefore, err := pgStore.ClaimPending(ctx, dbNow, 500, false)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(expectedBefore), 6)

	// First pass fails (simulated SIEM outage) -> schedules retry in audit_outbox_sink_deliveries.
	deliveredFail, err := shipper.ShipOnce(ctx)
	require.Error(t, err)
	require.Zero(t, deliveredFail)
	pendingAfterFail, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(len(expectedBefore)), pendingAfterFail)

	// Wait past the 5ms DB retry backoff, then recover and deliver 100% of events.
	time.Sleep(25 * time.Millisecond)
	delivered, err := shipper.ShipOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, len(expectedBefore), delivered)

	pendingAfter, err := pgStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(0), pendingAfter)

	continuity := auditdelivery.VerifyContinuity(expectedBefore, sink.received)
	require.True(t, continuity.AllContinuous, "expected unbroken per-account continuity: %+v", continuity)

	// Second independent sink still observes all committed rows independently.
	secondStore := auditdelivery.NewPGOutboxStoreForSink(pool, "siem-secondary")
	secondPending, err := secondStore.PendingCount(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(len(expectedBefore)), secondPending)
}
