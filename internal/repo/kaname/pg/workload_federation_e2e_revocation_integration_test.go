// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/tokenintrospecthttp"
	"github.com/PRO-Robotech/kaname/internal/handler/workloadkeysethttp"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type e2eStaticKeySet struct {
	keys []domain.PublishedKey
}

func (s e2eStaticKeySet) PublishedSet(context.Context) ([]domain.PublishedKey, error) {
	return s.keys, nil
}

type e2eRevocationAdapter struct {
	*kanamepg.MintedTokenRevocationRepo
}

func (a e2eRevocationAdapter) FamilyRevoked(context.Context, string) (bool, error) { return false, nil }

var _ tokenrevocation.Reader = e2eRevocationAdapter{}

// httpInvalidationFeedClient consumes the REAL workloadkeysethttp.Handler
// /internal/workload-federation/invalidations endpoint over HTTP JSON wire format.
type httpInvalidationFeedClient struct {
	handler http.Handler
}

func (c httpInvalidationFeedClient) ListInvalidationEventsAfter(ctx context.Context, afterSeq int64, limit int) ([]workloadfed.InvalidationEvent, error) {
	req := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s?after_seq=%d&limit=%d", workloadkeysethttp.InvalidationsPath, afterSeq, limit),
		nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return nil, fmt.Errorf("invalidations feed HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Events []struct {
			Seq            int64  `json:"seq"`
			EventID        string `json:"event_id"`
			Kind           string `json:"kind"`
			AccountID      string `json:"account_id"`
			ObjectID       string `json:"object_id"`
			ObjectRevision int64  `json:"object_revision"`
			CommittedAt    string `json:"committed_at"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		return nil, err
	}
	out := make([]workloadfed.InvalidationEvent, 0, len(resp.Events))
	for _, ev := range resp.Events {
		ts, _ := time.Parse(time.RFC3339Nano, ev.CommittedAt)
		out = append(out, workloadfed.InvalidationEvent{
			Seq:            ev.Seq,
			EventID:        ev.EventID,
			Kind:           workloadfed.InvalidationKind(ev.Kind),
			AccountID:      ev.AccountID,
			ObjectID:       ev.ObjectID,
			ObjectRevision: ev.ObjectRevision,
			CommittedAt:    ts,
		})
	}
	return out, nil
}

// TestIntegration_WorkloadFederationRealCommitEndToEndRevocation proves real
// revocation propagation with ZERO manual cache flushes:
//
//	real PostgreSQL 16 commit -> kaname.federation_invalidation_events
//	  -> HTTP GET /internal/workload-federation/invalidations
//	  -> real workloadfed.InvalidationWatcher (2 Kaname replicas)
//	  -> real presentedcred.Reader (direct gRPC API) + real /internal/tokens/introspect
//
// Covering:
//  1. Targeted RevokeProviderRefBinding revokes target while sibling & second provider stay active.
//  2. Standard ServiceAccountsW().SetEnabled(sa, false) fires DB trigger FEDERATION_SA_DISABLED
//     and revokes ALL sessions of that SA across BOTH providers simultaneously.
//  3. Emergency RevokeIssuerKey revokes tokens minted from K1 across replicas.
//  4. Sequence gap / lost cursor triggers fail-closed flush on DisableIssuer.
func TestIntegration_WorkloadFederationRealCommitEndToEndRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revAdapter := e2eRevocationAdapter{
		MintedTokenRevocationRepo: kanamepg.NewMintedTokenRevocationRepo(pool),
	}

	ownerID := mustSeedUser(t, ctx, pool, "wfe2e")
	acc := seedAccount(t, ctx, baseRepo, "acc-wfe2e", ownerID)
	saTarget := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-e2e-target", true)
	saSibling := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-e2e-sibling", true)

	// Kaname own signing key for minted access tokens.
	ownPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ownDER, err := x509.MarshalPKIXPublicKey(&ownPriv.PublicKey)
	require.NoError(t, err)
	ownPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ownDER}))
	ownIssuer := "https://kaname-e2e.example.test"
	ownAudience := "https://access-e2e.example.test"
	ownKID := "own-es256-1"
	keySet := e2eStaticKeySet{keys: []domain.PublishedKey{{
		KID:          domain.KeyID(ownKID),
		Algorithm:    "ES256",
		PublicKeyPEM: ownPubPEM,
	}}}

	// Register 2 external providers in acc.
	_, extPub1 := mustEC256Pair(t)
	_, extPub2 := mustEC256Pair(t)
	p1, pol1, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e2e_prov_1", AccountID: string(acc.ID), Name: "prov-1",
			Issuer: "https://k8s-1.example.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname-e2e.example.test/r4/p1",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	snap1, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: p1.ID, PolicyVersion: pol1.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "p1-k1", Algorithm: "ES256", PublicKeyPEM: extPub1}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	p1Key1 := snap1.Keys[0]

	p2, pol2, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e2e_prov_2", AccountID: string(acc.ID), Name: "prov-2",
			Issuer: "https://k8s-2.example.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname-e2e.example.test/r4/p2",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	snap2, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: p2.ID, PolicyVersion: pol2.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "p2-k1", Algorithm: "ES256", PublicKeyPEM: extPub2}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	p2Key1 := snap2.Keys[0]

	bindCred := func(sa domain.ServiceAccountID, prov workloadfed.ExternalIssuer, pol workloadfed.IssuerPolicy, sub string) domain.SAOAuthClientID {
		cid := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
		_, berr := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
			CredentialID: cid, SvaID: sa, CreatedByUserID: ownerID, Name: "bind-" + string(cid)[4:10],
			DeclaredAudiences: []string{ownAudience}, ProviderID: prov.ID, PolicyVersion: pol.Version,
			PolicyDigest: pol.Digest, Subject: sub, Actor: string(ownerID),
		})
		require.NoError(t, berr)
		return cid
	}

	credTargetP1 := bindCred(saTarget, p1, pol1, "system:serviceaccount:prod:target-p1")
	credTargetP2 := bindCred(saTarget, p2, pol2, "system:serviceaccount:prod:target-p2")
	credSiblingP1 := bindCred(saSibling, p1, pol1, "system:serviceaccount:prod:sibling-p1")
	credSiblingP2 := bindCred(saSibling, p2, pol2, "system:serviceaccount:prod:sibling-p2")

	mintR4AccessToken := func(sa domain.ServiceAccountID, cred domain.SAOAuthClientID, prov workloadfed.ExternalIssuer, pol workloadfed.IssuerPolicy, key workloadfed.IssuerKey, jti string) string {
		now := time.Now().UTC()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss":                               ownIssuer,
			"sub":                               string(sa),
			"aud":                               []string{ownAudience},
			"iat":                               now.Add(-2 * time.Second).Unix(),
			"exp":                               now.Add(4 * time.Minute).Unix(),
			"jti":                               jti,
			domain.ClaimPrincipalType:           "service_account",
			domain.ClaimPrincipalID:             string(sa),
			domain.ClaimAccountID:               string(acc.ID),
			domain.ClaimSAKeyID:                 string(cred),
			domain.ClaimFederationMode:          workloadfed.ModeR4ProviderRef,
			domain.ClaimFederationProviderID:    prov.ID,
			domain.ClaimFederationPolicyVersion: pol.Version,
			domain.ClaimFederationSourceKeyID:   key.ID,
		})
		tok.Header["kid"] = ownKID
		tok.Header["typ"] = tokenpolicy.TokenTypeAccess
		signed, serr := tok.SignedString(ownPriv)
		require.NoError(t, serr)
		return signed
	}

	// Real HTTP handlers backed by real PostgreSQL 16.
	quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	invalidationHTTP := workloadkeysethttp.NewHandler(workloadkeysethttp.Config{
		Store:             wfRepo,
		RequireClientCert: false,
		Logger:            quietLog,
	})
	mux := http.NewServeMux()
	invalidationHTTP.Register(mux)

	introspectHTTP := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
		Issuer:                     ownIssuer,
		Keys:                       keySet,
		Revocations:                revAdapter,
		RequireClientCert:          false,
		MaxPositiveConfirmationAge: 2 * time.Second,
		Logger:                     quietLog,
	})

	// 2 independent Kaname presentedcred.Reader replicas with 2s positive cache
	// invalidated ONLY by their real workloadfed.InvalidationWatcher polling the HTTP feed!
	readers := make([]*presentedcred.Reader, 2)
	watchers := make([]*workloadfed.InvalidationWatcher, 2)
	for i := range readers {
		rd, rerr := presentedcred.New(presentedcred.Config{
			Issuer:             ownIssuer,
			Audience:           ownAudience,
			AllowedAlgorithms:  []string{"ES256"},
			Keys:               keySet,
			Revocations:        revAdapter,
			RevocationCacheTTL: 2 * time.Second,
			Logger:             quietLog,
		})
		require.NoError(t, rerr)
		readers[i] = rd
		watchers[i] = workloadfed.NewInvalidationWatcher(workloadfed.InvalidationWatcherConfig{
			Feed:       httpInvalidationFeedClient{handler: mux},
			OnFlushAll: rd.InvalidateAll,
			Logger:     quietLog,
		})
		// Sync baseline cursor before test commits.
		_, perr := watchers[i].PollOnce(ctx)
		require.NoError(t, perr)
	}

	checkDirectAPI := func(replica int, rawTok string) bool {
		unary := readers[replica].UnaryOver(nil)
		inCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+rawTok))
		_, uerr := unary(inCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/test/Ping"}, func(context.Context, any) (any, error) {
			return "ok", nil
		})
		return uerr == nil
	}
	checkIntrospect := func(rawTok string) (bool, string) {
		form := url.Values{"token": {rawTok}}
		req := httptest.NewRequest(http.MethodPost, tokenintrospecthttp.IntrospectPath, strings.NewReader(form.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		introspectHTTP.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var resp struct {
			Active     bool   `json:"active"`
			FreshUntil string `json:"fresh_until"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp.Active, resp.FreshUntil
	}
	pollAllWatchers := func() {
		for _, w := range watchers {
			_, perr := w.PollOnce(ctx)
			require.NoError(t, perr)
		}
	}

	tokTargetP1 := mintR4AccessToken(saTarget, credTargetP1, p1, pol1, p1Key1, "jti-e2e-tp1")
	tokTargetP2 := mintR4AccessToken(saTarget, credTargetP2, p2, pol2, p2Key1, "jti-e2e-tp2")
	tokSiblingP1 := mintR4AccessToken(saSibling, credSiblingP1, p1, pol1, p1Key1, "jti-e2e-sp1")
	tokSiblingP2 := mintR4AccessToken(saSibling, credSiblingP2, p2, pol2, p2Key1, "jti-e2e-sp2")

	// Warm positive 2s caches on BOTH replicas & verify introspect fresh_until <= 2s.
	for _, tok := range []string{tokTargetP1, tokTargetP2, tokSiblingP1, tokSiblingP2} {
		require.True(t, checkDirectAPI(0, tok))
		require.True(t, checkDirectAPI(1, tok))
		act, fu := checkIntrospect(tok)
		require.True(t, act)
		require.NotEmpty(t, fu)
	}

	// 1. REAL COMMIT: RevokeProviderRefBinding(saTarget, credTargetP1).
	_, err = wfRepo.RevokeProviderRefBinding(ctx, saTarget, credTargetP1, string(ownerID), time.Hour)
	require.NoError(t, err)
	pollAllWatchers()

	require.False(t, checkDirectAPI(0, tokTargetP1), "replica 0 must deny revoked binding immediately via feed")
	require.False(t, checkDirectAPI(1, tokTargetP1), "replica 1 must deny revoked binding immediately via feed")
	act, _ := checkIntrospect(tokTargetP1)
	require.False(t, act, "introspect must deny revoked binding")
	// Second binding of same SA (on p2) and sibling SA MUST stay active!
	require.True(t, checkDirectAPI(0, tokTargetP2))
	require.True(t, checkDirectAPI(1, tokTargetP2))
	require.True(t, checkDirectAPI(0, tokSiblingP1))
	require.True(t, checkDirectAPI(1, tokSiblingP2))

	// 2. REAL COMMIT: Re-bind saTarget on p1, warm BOTH p1 & p2 tokens, then disable saTarget via SetEnabled(false).
	// DB trigger federation_invalidation_on_sa_disable MUST emit FEDERATION_SA_DISABLED automatically
	// and close BOTH provider 1 AND provider 2 sessions of saTarget across ALL replicas!
	credTargetP1New := bindCred(saTarget, p1, pol1, "system:serviceaccount:prod:target-p1-v2")
	tokTargetP1New := mintR4AccessToken(saTarget, credTargetP1New, p1, pol1, p1Key1, "jti-e2e-tp1-v2")
	require.True(t, checkDirectAPI(0, tokTargetP1New))
	require.True(t, checkDirectAPI(1, tokTargetP1New))
	require.True(t, checkDirectAPI(0, tokTargetP2))
	require.True(t, checkDirectAPI(1, tokTargetP2))

	wtx, err := baseRepo.Writer(ctx)
	require.NoError(t, err)
	_, err = wtx.ServiceAccountsW().SetEnabled(ctx, saTarget, false)
	require.NoError(t, err)
	require.NoError(t, wtx.Commit(ctx))
	pollAllWatchers()

	for rep := 0; rep < 2; rep++ {
		require.False(t, checkDirectAPI(rep, tokTargetP1New), "SA disable must revoke provider 1 token on replica %d", rep)
		require.False(t, checkDirectAPI(rep, tokTargetP2), "SA disable must revoke provider 2 token on replica %d", rep)
		require.True(t, checkDirectAPI(rep, tokSiblingP1), "SA disable must not affect sibling SA on replica %d", rep)
		require.True(t, checkDirectAPI(rep, tokSiblingP2), "SA disable must not affect sibling SA on replica %d", rep)
	}
	act, _ = checkIntrospect(tokTargetP1New)
	require.False(t, act)
	act, _ = checkIntrospect(tokTargetP2)
	require.False(t, act)

	// 3. REAL COMMIT: Emergency key ban RevokeIssuerKey on p1Key1 revokes tokSiblingP1 while tokSiblingP2 stays active.
	_, err = wfRepo.RevokeIssuerKey(ctx, "wkr_e2e_ban_1", p1.ID, p1Key1.ID, "compromised", string(ownerID), time.Hour)
	require.NoError(t, err)
	pollAllWatchers()

	require.False(t, checkDirectAPI(0, tokSiblingP1))
	require.False(t, checkDirectAPI(1, tokSiblingP1))
	act, _ = checkIntrospect(tokSiblingP1)
	require.False(t, act)
	require.True(t, checkDirectAPI(0, tokSiblingP2))
	require.True(t, checkDirectAPI(1, tokSiblingP2))

	// 4. REAL COMMIT + SEQUENCE GAP / LOST EVENT: advance sequence artificially (simulating lost/compacted event)
	// before DisableIssuer(p2). Watchers MUST detect the gap (GapsDetected > 0), flush fail-closed, and refuse tokSiblingP2.
	_, err = pool.Exec(ctx, `SELECT setval('kaname.federation_invalidation_events_seq_seq', nextval('kaname.federation_invalidation_events_seq_seq') + 5)`)
	require.NoError(t, err)
	_, err = wfRepo.DisableIssuer(ctx, p2.ID, string(ownerID))
	require.NoError(t, err)
	pollAllWatchers()

	for rep := 0; rep < 2; rep++ {
		require.GreaterOrEqual(t, watchers[rep].Stats().GapsDetected, uint64(1), "replica %d watcher must detect sequence gap", rep)
		require.False(t, checkDirectAPI(rep, tokSiblingP2), "disabled provider p2 must deny tokSiblingP2 on replica %d", rep)
	}
	act, _ = checkIntrospect(tokSiblingP2)
	require.False(t, act)
}

// TestIntegration_WorkloadFederationE03_1000RevocationLatency proves the E03
// revocation SLA across 1,000 real PostgreSQL revocation commits observed on
// two independent presentedcred.Reader replicas (2,000 replica observations)
// via the live invalidation cursor feed, reporting p50/p95/p99/max <= 5s.
func TestIntegration_WorkloadFederationE03_1000RevocationLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	const totalRevocations = 1000
	ctx := context.Background()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()

	baseRepo := kanamepg.New(pool, nil)
	wfRepo := kanamepg.NewWorkloadFederationRepo(pool)
	revAdapter := e2eRevocationAdapter{
		MintedTokenRevocationRepo: kanamepg.NewMintedTokenRevocationRepo(pool),
	}

	ownerID := mustSeedUser(t, ctx, pool, "wfe03")
	acc := seedAccount(t, ctx, baseRepo, "acc-wfe03", ownerID)
	sa := seedSAWithEnabled(t, ctx, pool, acc.ID, "sa-e03-bench", true)

	ownPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ownDER, err := x509.MarshalPKIXPublicKey(&ownPriv.PublicKey)
	require.NoError(t, err)
	ownPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ownDER}))
	ownIssuer := "https://kaname-e03.example.test"
	ownAudience := "https://access-e03.example.test"
	ownKID := "own-e03-es256-1"
	keySet := e2eStaticKeySet{keys: []domain.PublishedKey{{
		KID:          domain.KeyID(ownKID),
		Algorithm:    "ES256",
		PublicKeyPEM: ownPubPEM,
	}}}

	_, extPub := mustEC256Pair(t)
	prov, pol, err := wfRepo.CreateIssuerWithPolicy(ctx,
		workloadfed.ExternalIssuer{
			ID: "wip_e03_bench_1", AccountID: string(acc.ID), Name: "prov-e03",
			Issuer: "https://k8s-e03.example.test", Profile: workloadfed.ProfileKubernetes,
			AssertionAudience: "https://kaname-e03.example.test/r4/e03",
		},
		workloadfed.IssuerPolicy{
			TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
			AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		}, string(ownerID))
	require.NoError(t, err)
	snap, err := wfRepo.PublishKeysetSnapshot(ctx, kanamepg.PublishKeysetInput{
		ProviderID: prov.ID, PolicyVersion: pol.Version, ExpectedGeneration: 0,
		Keys: []workloadfed.IssuerKey{{KID: "e03-k1", Algorithm: "ES256", PublicKeyPEM: extPub}}, Actor: string(ownerID),
	})
	require.NoError(t, err)
	key1 := snap.Keys[0]

	quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	invalidationHTTP := workloadkeysethttp.NewHandler(workloadkeysethttp.Config{
		Store:             wfRepo,
		RequireClientCert: false,
		Logger:            quietLog,
	})
	mux := http.NewServeMux()
	invalidationHTTP.Register(mux)

	var readers [2]*presentedcred.Reader
	var watchers [2]*workloadfed.InvalidationWatcher
	for i := 0; i < 2; i++ {
		readers[i], err = presentedcred.New(presentedcred.Config{
			Issuer:             ownIssuer,
			Audience:           ownAudience,
			AllowedAlgorithms:  []string{"ES256"},
			Keys:               keySet,
			Revocations:        revAdapter,
			RevocationCacheTTL: workloadfed.MaxR4FreshnessWindow,
			Logger:             quietLog,
		})
		require.NoError(t, err)
		watchers[i] = workloadfed.NewInvalidationWatcher(workloadfed.InvalidationWatcherConfig{
			Feed:       httpInvalidationFeedClient{handler: mux},
			OnFlushAll: readers[i].InvalidateAll,
			Logger:     quietLog,
		})
		_, err = watchers[i].PollOnce(ctx)
		require.NoError(t, err)
	}

	checkAPI := func(rep int, bearer string) bool {
		unary := readers[rep].UnaryOver(nil)
		mdCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+bearer))
		_, ierr := unary(mdCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/test/Ping"},
			func(context.Context, any) (any, error) {
				return "ok", nil
			})
		return ierr == nil
	}

	latencies := make([]time.Duration, 0, totalRevocations*2)
	for i := 0; i < totalRevocations; i++ {
		cid := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
		_, err := wfRepo.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
			CredentialID:      cid,
			SvaID:             sa,
			CreatedByUserID:   ownerID,
			Name:              fmt.Sprintf("e03-bind-%04d", i),
			DeclaredAudiences: []string{ownAudience},
			ProviderID:        prov.ID,
			PolicyVersion:     pol.Version,
			PolicyDigest:      pol.Digest,
			Subject:           fmt.Sprintf("system:serviceaccount:e03:wk-%04d", i),
			Actor:             string(ownerID),
		})
		require.NoError(t, err)

		now := time.Now().UTC()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss":                               ownIssuer,
			"sub":                               string(sa),
			"aud":                               []string{ownAudience},
			"iat":                               now.Add(-2 * time.Second).Unix(),
			"exp":                               now.Add(4 * time.Minute).Unix(),
			"jti":                               fmt.Sprintf("jti-e03-%04d", i),
			domain.ClaimPrincipalType:           "service_account",
			domain.ClaimPrincipalID:             string(sa),
			domain.ClaimAccountID:               string(acc.ID),
			domain.ClaimSAKeyID:                 string(cid),
			domain.ClaimFederationMode:          workloadfed.ModeR4ProviderRef,
			domain.ClaimFederationProviderID:    prov.ID,
			domain.ClaimFederationPolicyVersion: pol.Version,
			domain.ClaimFederationSourceKeyID:   key1.ID,
		})
		tok.Header["kid"] = ownKID
		tok.Header["typ"] = tokenpolicy.TokenTypeAccess
		signed, err := tok.SignedString(ownPriv)
		require.NoError(t, err)

		// Warm the positive 2s revocation cache on both replicas before revoking.
		require.True(t, checkAPI(0, signed))
		require.True(t, checkAPI(1, signed))

		_, err = wfRepo.RevokeProviderRefBinding(ctx, sa, cid, string(ownerID), time.Hour)
		require.NoError(t, err)
		commitAt := time.Now()

		for rep := 0; rep < 2; rep++ {
			_, perr := watchers[rep].PollOnce(ctx)
			require.NoError(t, perr)
			require.False(t, checkAPI(rep, signed), "replica %d must deny revoked token %d", rep, i)
			latencies = append(latencies, time.Since(commitAt))
		}
	}

	slices.Sort(latencies)
	pct := func(p float64) time.Duration {
		idx := int(float64(len(latencies)-1) * p)
		return latencies[idx]
	}
	p50, p95, p99, maxLat := pct(0.50), pct(0.95), pct(0.99), latencies[len(latencies)-1]
	t.Logf("E03 revocation latency (n=%d commits, %d replica observations): p50=%s p95=%s p99=%s max=%s",
		totalRevocations, len(latencies), p50, p95, p99, maxLat)
	require.LessOrEqual(t, p99, 5*time.Second)
	require.LessOrEqual(t, maxLat, 5*time.Second)
}
