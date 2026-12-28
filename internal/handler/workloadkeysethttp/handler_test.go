// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadkeysethttp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type memoryKeysetStore struct {
	status       workloadfed.KeysetStatus
	snaps        map[int64]workloadfed.KeysetSnapshot
	revokedThumb map[string]bool
	events       []workloadfed.InvalidationEvent
	clock        func() time.Time
}

func (m *memoryKeysetStore) GetKeysetStatus(_ context.Context, providerID string, policyVersion int64) (workloadfed.KeysetStatus, error) {
	if m.status.ProviderID != providerID || m.status.PolicyVersion != policyVersion {
		return workloadfed.KeysetStatus{}, workloadfed.ErrUnknownProvider
	}
	return m.status, nil
}

func (m *memoryKeysetStore) PublishKeysetSnapshotIdempotent(_ context.Context, in kanamepg.PublishKeysetInput) (workloadfed.KeysetSnapshot, bool, error) {
	for i := range in.Keys {
		pub, err := workloadfed.ParsePublicKeyPEM(in.Keys[i].PublicKeyPEM, in.Keys[i].Algorithm)
		if err != nil {
			return workloadfed.KeysetSnapshot{}, false, err
		}
		thumb, err := workloadfed.JWKThumbprintSHA256(pub)
		if err != nil {
			return workloadfed.KeysetSnapshot{}, false, err
		}
		in.Keys[i].ThumbprintSHA256 = thumb
		if m.revokedThumb[thumb] {
			return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrKeyMaterialRevoked
		}
	}
	checksum, err := workloadfed.ComputeSnapshotChecksum(in.Keys)
	if err != nil {
		return workloadfed.KeysetSnapshot{}, false, err
	}
	nextGen := in.ExpectedGeneration + 1
	if m.status.ActiveGeneration != in.ExpectedGeneration {
		if m.status.ActiveGeneration == nextGen {
			if existing, ok := m.snaps[nextGen]; ok && existing.ChecksumSHA256 == checksum {
				return existing, true, nil
			}
		}
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrGenerationConflict
	}
	now := m.clock().UTC()
	stale := now.Add(in.FreshnessWindow)
	snap := workloadfed.KeysetSnapshot{
		ProviderID:     in.ProviderID,
		PolicyVersion:  in.PolicyVersion,
		Generation:     nextGen,
		ChecksumSHA256: checksum,
		ConfirmedAt:    now,
		StaleAfter:     &stale,
		Keys:           in.Keys,
		CreatedAt:      now,
	}
	m.snaps[nextGen] = snap
	m.status.ActiveGeneration = nextGen
	m.status.ChecksumSHA256 = checksum
	m.status.ConfirmedAt = &now
	m.status.StaleAfter = &stale
	m.status.KeyCount = len(in.Keys)
	m.status.IssuerState = workloadfed.IssuerStateActive
	return snap, false, nil
}

func (m *memoryKeysetStore) ListInvalidationEventsAfter(_ context.Context, afterSeq int64, limit int) ([]workloadfed.InvalidationEvent, error) {
	var out []workloadfed.InvalidationEvent
	for _, ev := range m.events {
		if ev.Seq > afterSeq {
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func makeTLSStateWithURI(uriStr string) *tls.ConnectionState {
	u, _ := url.Parse(uriStr)
	cert := &x509.Certificate{
		Subject: pkix.Name{CommonName: "controller"},
		URIs:    []*url.URL{u},
	}
	return &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{cert}},
	}
}

func TestManagedPush_MTLSBindingIdempotencyConflictAndRevokedKey(t *testing.T) {
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk1, _ := workloadfed.PublicKeyToJWK("k1", "EdDSA", pub1)
	jwk2, _ := workloadfed.PublicKeyToJWK("k2", "EdDSA", pub2)
	jwks1, _ := json.Marshal(map[string]any{"keys": []any{jwk1}})
	jwks2, _ := json.Marshal(map[string]any{"keys": []any{jwk2}})

	store := &memoryKeysetStore{
		status: workloadfed.KeysetStatus{
			ProviderID:    "wip_push1",
			AccountID:     "acc_a",
			PolicyVersion: 1,
			Issuer:        "https://k8s-a.internal",
			IssuerState:   workloadfed.IssuerStatePendingKeys,
			TrustMode:     workloadfed.TrustModeManagedPush,
			SourceConfig: map[string]any{
				"publisher_san": "spiffe://cluster-a/controller",
				"source_ref":    "cluster-a-keys",
				"cluster_id":    "cls_a",
			},
			AllowedAlgs: []string{"EdDSA"},
		},
		snaps:        map[int64]workloadfed.KeysetSnapshot{},
		revokedThumb: map[string]bool{},
		clock:        func() time.Time { return now },
	}
	h := NewHandler(Config{
		Store:             store,
		RequireClientCert: true,
		FreshnessWindow:   30 * time.Minute,
	})

	post := func(tlsState *tls.ConnectionState, authHeader string, payload map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, PublishPath, bytes.NewReader(raw))
		req.TLS = tlsState
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		rr := httptest.NewRecorder()
		h.HandlePublish(rr, req)
		return rr
	}

	validBody := map[string]any{
		"account_id":          "acc_a",
		"cluster_id":          "cls_a",
		"provider_id":         "wip_push1",
		"policy_version":      1,
		"source_ref":          "cluster-a-keys",
		"expected_generation": 0,
		"generation":          1,
		"jwks":                json.RawMessage(jwks1),
	}

	// 1. Missing client cert -> 401.
	if rr := post(nil, "", validBody); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing cert: got %d want 401", rr.Code)
	}
	// 2. Wrong controller SAN (cluster B) -> 403.
	if rr := post(makeTLSStateWithURI("spiffe://cluster-b/controller"), "", validBody); rr.Code != http.StatusForbidden {
		t.Fatalf("wrong SAN: got %d want 403", rr.Code)
	}
	// 3. Authorization Bearer header rejected even with valid cert -> 401.
	if rr := post(makeTLSStateWithURI("spiffe://cluster-a/controller"), "Bearer tok", validBody); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bearer header: got %d want 401", rr.Code)
	}
	// 4. subject_token in body rejected -> 400.
	withSubTok := map[string]any{}
	for k, v := range validBody {
		withSubTok[k] = v
	}
	withSubTok["subject_token"] = "a.b.c"
	if rr := post(makeTLSStateWithURI("spiffe://cluster-a/controller"), "", withSubTok); rr.Code != http.StatusBadRequest {
		t.Fatalf("subject_token in body: got %d want 400", rr.Code)
	}

	// 5. Valid first publish -> 200, idempotent_replay=false, stale_after=T1.
	rr1 := post(makeTLSStateWithURI("spiffe://cluster-a/controller"), "", validBody)
	if rr1.Code != http.StatusOK {
		t.Fatalf("valid publish: got %d (%s)", rr1.Code, rr1.Body.String())
	}
	var resp1 map[string]any
	_ = json.Unmarshal(rr1.Body.Bytes(), &resp1)
	if resp1["idempotent_replay"] != false || resp1["generation"] != float64(1) {
		t.Fatalf("unexpected first publish response: %v", resp1)
	}
	firstStale := resp1["stale_after"].(string)

	// 6. Advance clock and replay exact same (gen=1, checksum) -> 200, idempotent_replay=true, SAME stale_after!
	now = now.Add(10 * time.Minute)
	rrReplay := post(makeTLSStateWithURI("spiffe://cluster-a/controller"), "", validBody)
	if rrReplay.Code != http.StatusOK {
		t.Fatalf("idempotent replay: got %d (%s)", rrReplay.Code, rrReplay.Body.String())
	}
	var respReplay map[string]any
	_ = json.Unmarshal(rrReplay.Body.Bytes(), &respReplay)
	if respReplay["idempotent_replay"] != true {
		t.Fatalf("expected idempotent_replay=true, got %v", respReplay)
	}
	if respReplay["stale_after"] != firstStale {
		t.Fatalf("idempotent replay extended stale_after: got %v want %v", respReplay["stale_after"], firstStale)
	}

	// 7. Same generation=1 with DIFFERENT keyset -> 409 Conflict!
	conflictBody := map[string]any{}
	for k, v := range validBody {
		conflictBody[k] = v
	}
	conflictBody["jwks"] = json.RawMessage(jwks2)
	if rr := post(makeTLSStateWithURI("spiffe://cluster-a/controller"), "", conflictBody); rr.Code != http.StatusConflict {
		t.Fatalf("conflicting same generation: got %d want 409", rr.Code)
	}

	// 8. Re-introducing emergency-revoked key thumbprint under a NEW kid -> 409 Conflict!
	thumb2, _ := workloadfed.JWKThumbprintSHA256(pub2)
	store.revokedThumb[thumb2] = true
	jwk2NewKid, _ := workloadfed.PublicKeyToJWK("k2-renamed", "EdDSA", pub2)
	jwks2NewKid, _ := json.Marshal(map[string]any{"keys": []any{jwk2NewKid}})
	revokedBody := map[string]any{}
	for k, v := range validBody {
		revokedBody[k] = v
	}
	revokedBody["expected_generation"] = 1
	revokedBody["generation"] = 2
	revokedBody["jwks"] = json.RawMessage(jwks2NewKid)
	if rr := post(makeTLSStateWithURI("spiffe://cluster-a/controller"), "", revokedBody); rr.Code != http.StatusConflict {
		t.Fatalf("revoked key material under new kid: got %d want 409 (%s)", rr.Code, rr.Body.String())
	}
}

func TestInvalidationsFeed_CursorAndMTLS(t *testing.T) {
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	store := &memoryKeysetStore{
		events: []workloadfed.InvalidationEvent{
			{Seq: 1, EventID: "evt_0123456789abcdefghjkmn", Kind: workloadfed.InvalidationBindingRevoked, AccountID: "acc_a", ObjectID: "soc_1", ObjectRevision: 2, CommittedAt: now},
			{Seq: 2, EventID: "evt_0123456789abcdefghjkm2", Kind: workloadfed.InvalidationKeyRevoked, AccountID: "acc_a", ObjectID: "wik_1", ObjectRevision: 3, CommittedAt: now},
		},
	}
	h := NewHandler(Config{
		Store:             store,
		RequireClientCert: true,
	})

	// Missing cert rejected.
	reqNoCert := httptest.NewRequest(http.MethodGet, InvalidationsPath+"?after_seq=0", nil)
	rrNoCert := httptest.NewRecorder()
	h.HandleInvalidations(rrNoCert, reqNoCert)
	if rrNoCert.Code != http.StatusUnauthorized {
		t.Fatalf("missing cert: got %d want 401", rrNoCert.Code)
	}

	// Cursor after_seq=1 returns only seq=2 and next_seq=2.
	req := httptest.NewRequest(http.MethodGet, InvalidationsPath+"?after_seq=1&limit=50", nil)
	req.TLS = makeTLSStateWithURI("spiffe://kacho/api-gateway")
	rr := httptest.NewRecorder()
	h.HandleInvalidations(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid feed query: got %d (%s)", rr.Code, rr.Body.String())
	}
	var body struct {
		Events  []map[string]any `json:"events"`
		NextSeq int64            `json:"next_seq"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Events) != 1 || body.NextSeq != 2 {
		t.Fatalf("unexpected feed payload: %+v", body)
	}
}
