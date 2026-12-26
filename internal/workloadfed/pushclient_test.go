// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

func jsonHTTPResponse(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func makeEd25519JWK(t *testing.T, kid string) map[string]any {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwk, err := PublicKeyToJWK(kid, tokenpolicy.AlgEdDSA, pub)
	if err != nil {
		t.Fatalf("PublicKeyToJWK: %v", err)
	}
	return jwk
}

func TestManagedPushClient_LifecycleRotationConflictAndSecurityGuards(t *testing.T) {
	t.Parallel()

	k1 := makeEd25519JWK(t, "k1")
	k2 := makeEd25519JWK(t, "k2")

	var mu sync.Mutex
	clusterIssuer := "https://kubernetes.default.svc.cluster.local"
	clusterJWKSURI := "https://kubernetes.default.svc.cluster.local/openid/v1/jwks"
	clusterKeys := []map[string]any{k1}
	redirectCluster := false

	var (
		activeGen      int64
		activeChecksum string
		injectConflict bool
		sawAuthHeader  bool
	)

	clusterRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		if redirectCluster {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://evil.example/jwks"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			return jsonHTTPResponse(http.StatusOK, map[string]any{
				"issuer":   clusterIssuer,
				"jwks_uri": clusterJWKSURI,
			}), nil
		case "/openid/v1/jwks":
			return jsonHTTPResponse(http.StatusOK, map[string]any{"keys": clusterKeys}), nil
		default:
			return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": "not_found"}), nil
		}
	})

	kanameRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			sawAuthHeader = true
			return jsonHTTPResponse(http.StatusUnauthorized, map[string]any{"error": "authorization_header_forbidden"}), nil
		}
		switch r.URL.Path {
		case managedPushStatusPath:
			return jsonHTTPResponse(http.StatusOK, map[string]any{
				"provider_id":       r.URL.Query().Get("provider_id"),
				"account_id":        "acc_1",
				"policy_version":    1,
				"state":             "ACTIVE",
				"trust_mode":        "MANAGED_PUSH",
				"active_generation": activeGen,
				"checksum_sha256":   activeChecksum,
				"key_count":         len(clusterKeys),
			}), nil
		case managedPushPublishPath:
			var req managedPushPublishWire
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return jsonHTTPResponse(http.StatusBadRequest, map[string]any{"error": "invalid_request"}), nil
			}
			if injectConflict {
				injectConflict = false
				activeGen++
				return jsonHTTPResponse(http.StatusConflict, map[string]any{"error": "generation_conflict"}), nil
			}
			if req.ExpectedGeneration != activeGen {
				return jsonHTTPResponse(http.StatusConflict, map[string]any{"error": "generation_conflict"}), nil
			}
			keys := make([]IssuerKey, 0, len(req.Keys))
			for _, item := range req.Keys {
				pub, err := ParsePublicKeyPEM(item.PublicKeyPEM, item.Algorithm)
				if err != nil {
					return jsonHTTPResponse(http.StatusBadRequest, map[string]any{"error": "invalid_request"}), nil
				}
				thumb, err := JWKThumbprintSHA256(pub)
				if err != nil {
					return jsonHTTPResponse(http.StatusBadRequest, map[string]any{"error": "invalid_request"}), nil
				}
				keys = append(keys, IssuerKey{
					KID:              item.KID,
					Algorithm:        item.Algorithm,
					ThumbprintSHA256: thumb,
					PublicKeyPEM:     item.PublicKeyPEM,
				})
			}
			checksum, err := ComputeSnapshotChecksum(keys)
			if err != nil {
				return jsonHTTPResponse(http.StatusBadRequest, map[string]any{"error": "invalid_request"}), nil
			}
			replay := activeGen > 0 && checksum == activeChecksum
			if !replay {
				activeGen++
				activeChecksum = checksum
			}
			now := time.Now().UTC()
			return jsonHTTPResponse(http.StatusOK, map[string]any{
				"provider_id":       req.ProviderID,
				"policy_version":    req.PolicyVersion,
				"generation":        activeGen,
				"checksum_sha256":   activeChecksum,
				"confirmed_at":      now.Format(time.RFC3339Nano),
				"stale_after":       now.Add(24 * time.Hour).Format(time.RFC3339Nano),
				"idempotent_replay": replay,
				"key_count":         len(keys),
			}), nil
		default:
			return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": "not_found"}), nil
		}
	})

	client, err := NewManagedPushClient(ManagedPushClientConfig{
		KanameBaseURL:     "https://kaname-internal.platform.svc:8443",
		KanameHTTPClient:  &http.Client{Transport: kanameRT},
		ClusterHTTPClient: &http.Client{Transport: clusterRT},
	})
	if err != nil {
		t.Fatalf("NewManagedPushClient: %v", err)
	}

	target := ManagedPushTarget{
		AccountID:      "acc_1",
		ClusterID:      "cls_1",
		ProviderID:     "wip_k8s_cls1",
		PolicyVersion:  1,
		SourceRef:      "k8s-controller/cls_1",
		ExpectedIssuer: "https://kubernetes.default.svc.cluster.local",
		DiscoveryURL:   "https://kubernetes.default.svc.cluster.local/.well-known/openid-configuration",
		AllowedAlgs:    []string{tokenpolicy.AlgEdDSA},
	}

	// 1. Initial publish (gen 0 -> 1)
	res1, err := client.SyncOnce(context.Background(), target)
	if err != nil {
		t.Fatalf("SyncOnce initial: %v", err)
	}
	if res1.Generation != 1 || res1.IdempotentReplay || res1.KeyCount != 1 {
		t.Fatalf("unexpected initial push result: %+v", res1)
	}

	// 2. Idempotent replay (same K1 -> gen 1, replay=true)
	resReplay, err := client.SyncOnce(context.Background(), target)
	if err != nil {
		t.Fatalf("SyncOnce replay: %v", err)
	}
	if resReplay.Generation != 1 || !resReplay.IdempotentReplay || resReplay.ChecksumSHA256 != res1.ChecksumSHA256 {
		t.Fatalf("expected idempotent replay at gen 1, got %+v", resReplay)
	}

	// 3. Key rotation overlap K1+K2 -> gen 2
	mu.Lock()
	clusterKeys = []map[string]any{k1, k2}
	mu.Unlock()
	res2, err := client.SyncOnce(context.Background(), target)
	if err != nil {
		t.Fatalf("SyncOnce K1+K2: %v", err)
	}
	if res2.Generation != 2 || res2.KeyCount != 2 || res2.IdempotentReplay {
		t.Fatalf("expected gen 2 with 2 keys, got %+v", res2)
	}

	// 4. Generation conflict self-heals on single retry (K2 only -> active bumped 2->3 on conflict, retry succeeds at gen 4)
	mu.Lock()
	clusterKeys = []map[string]any{k2}
	injectConflict = true
	mu.Unlock()
	res3, err := client.SyncOnce(context.Background(), target)
	if err != nil {
		t.Fatalf("SyncOnce conflict retry: %v", err)
	}
	if res3.Generation != 4 || res3.KeyCount != 1 {
		t.Fatalf("expected gen 4 after conflict retry, got %+v", res3)
	}

	// 5. Issuer mismatch fails closed
	mu.Lock()
	clusterIssuer = "https://impostor.cluster.local"
	mu.Unlock()
	if _, err := client.SyncOnce(context.Background(), target); !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("expected ErrUnsafeDestination on issuer mismatch, got %v", err)
	}

	// 6. Redirect refused
	mu.Lock()
	clusterIssuer = target.ExpectedIssuer
	redirectCluster = true
	mu.Unlock()
	if _, err := client.SyncOnce(context.Background(), target); !errors.Is(err, ErrRedirectForbidden) {
		t.Fatalf("expected ErrRedirectForbidden on 302 redirect, got %v", err)
	}

	if sawAuthHeader {
		t.Fatal("MANAGED_PUSH client must never send an Authorization header to Kaname")
	}
}

func TestManagedPushClient_RejectsNonHTTPSBaseURL(t *testing.T) {
	t.Parallel()
	if _, err := NewManagedPushClient(ManagedPushClientConfig{
		KanameBaseURL: "http://kaname-internal.local:8080",
	}); !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("expected ErrUnsafeDestination for http URL, got %v", err)
	}
	if _, err := NewManagedPushClient(ManagedPushClientConfig{
		KanameBaseURL: "https://user:pass@kaname-internal.local:8443",
	}); !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("expected ErrUnsafeDestination for userinfo URL, got %v", err)
	}
}
