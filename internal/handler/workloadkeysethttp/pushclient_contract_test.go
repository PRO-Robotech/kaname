// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadkeysethttp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type contractRoundTripFunc func(*http.Request) (*http.Response, error)

func (f contractRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestManagedPushClient_EndToEndWithHandlerMTLS(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 23, 14, 30, 0, 0, time.UTC)
	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk1, err := workloadfed.PublicKeyToJWK("k1", tokenpolicy.AlgEdDSA, pub1)
	if err != nil {
		t.Fatal(err)
	}
	jwk2, err := workloadfed.PublicKeyToJWK("k2", tokenpolicy.AlgEdDSA, pub2)
	if err != nil {
		t.Fatal(err)
	}

	const (
		controllerSAN = "spiffe://platform.local/ns/iori-system/sa/keyset-pusher"
		issuerURL     = "https://kubernetes.default.svc.cluster.local"
	)

	store := &memoryKeysetStore{
		status: workloadfed.KeysetStatus{
			ProviderID:    "wip_iori_cls1",
			AccountID:     "acc_1",
			PolicyVersion: 1,
			Issuer:        issuerURL,
			IssuerState:   workloadfed.IssuerStatePendingKeys,
			TrustMode:     workloadfed.TrustModeManagedPush,
			AllowedAlgs:   []string{tokenpolicy.AlgEdDSA},
			SourceConfig: map[string]any{
				"source_ref":    "iori-controller/cls-1",
				"cluster_id":    "cls-1",
				"publisher_san": []any{controllerSAN},
			},
		},
		snaps:        make(map[int64]workloadfed.KeysetSnapshot),
		revokedThumb: make(map[string]bool),
		clock:        func() time.Time { return now },
	}
	handler := NewHandler(Config{
		Store:             store,
		RequireClientCert: true,
		FreshnessWindow:   24 * time.Hour,
	})
	mux := http.NewServeMux()
	handler.Register(mux)

	var mu sync.Mutex
	clusterKeys := []map[string]any{jwk1}
	callerSAN := controllerSAN

	clusterRT := contractRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			raw, _ := json.Marshal(map[string]any{
				"issuer":   issuerURL,
				"jwks_uri": issuerURL + "/openid/v1/jwks",
			})
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		case "/openid/v1/jwks":
			raw, _ := json.Marshal(map[string]any{"keys": clusterKeys})
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
	})

	kanameRT := contractRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		san := callerSAN
		mu.Unlock()
		clone := r.Clone(r.Context())
		clone.TLS = makeTLSStateWithURI(san)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, clone)
		return rec.Result(), nil
	})

	client, err := workloadfed.NewManagedPushClient(workloadfed.ManagedPushClientConfig{
		KanameBaseURL:     "https://kaname-internal.platform.svc:8443",
		KanameHTTPClient:  &http.Client{Transport: kanameRT},
		ClusterHTTPClient: &http.Client{Transport: clusterRT},
	})
	if err != nil {
		t.Fatalf("NewManagedPushClient: %v", err)
	}

	target := workloadfed.ManagedPushTarget{
		AccountID:      "acc_1",
		ClusterID:      "cls-1",
		ProviderID:     "wip_iori_cls1",
		PolicyVersion:  1,
		SourceRef:      "iori-controller/cls-1",
		ExpectedIssuer: issuerURL,
		DiscoveryURL:   issuerURL + "/.well-known/openid-configuration",
		AllowedAlgs:    []string{tokenpolicy.AlgEdDSA},
	}

	// 1. Initial publish transitions PENDING_KEYS -> ACTIVE at gen 1.
	res1, err := client.SyncOnce(context.Background(), target)
	if err != nil {
		t.Fatalf("SyncOnce initial: %v", err)
	}
	if res1.Generation != 1 || res1.KeyCount != 1 || res1.IdempotentReplay {
		t.Fatalf("unexpected initial result: %+v", res1)
	}

	// 2. Overlap rotation K1+K2 advances to gen 2.
	mu.Lock()
	clusterKeys = []map[string]any{jwk1, jwk2}
	mu.Unlock()
	res2, err := client.SyncOnce(context.Background(), target)
	if err != nil {
		t.Fatalf("SyncOnce K1+K2: %v", err)
	}
	if res2.Generation != 2 || res2.KeyCount != 2 {
		t.Fatalf("expected gen 2 with 2 keys, got %+v", res2)
	}

	// 3. Unauthorized mTLS SAN is rejected with 403 publisher_forbidden.
	mu.Lock()
	callerSAN = "spiffe://platform.local/ns/other/sa/impostor"
	mu.Unlock()
	if _, err := client.SyncOnce(context.Background(), target); err == nil {
		t.Fatal("expected unauthorized mTLS SAN to be rejected")
	}

	// 4. Emergency-revoked key material cannot be re-published.
	mu.Lock()
	callerSAN = controllerSAN
	thumb1, _ := workloadfed.JWKThumbprintSHA256(pub1)
	store.revokedThumb[thumb1] = true
	clusterKeys = []map[string]any{jwk1}
	mu.Unlock()
	if _, err := client.SyncOnce(context.Background(), target); !errors.Is(err, workloadfed.ErrKeyMaterialRevoked) {
		t.Fatalf("expected ErrKeyMaterialRevoked when pushing revoked key, got %v", err)
	}
}
