// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestOIDCJWKSOriginPreservesLegacyApprovedHost(t *testing.T) {
	const discovery = "https://idp.example.test/.well-known/openid-configuration"
	_, approved, err := extractPinnedOIDCConfig(OIDCPolicyTarget{SourceConfig: map[string]any{
		"discovery_url": discovery, "allowed_jwks_host": "jwks.example.test",
	}})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NormalizeTransportTrust(TransportTrust{}, discovery, true)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := validatePinnedHTTPSURL("https://jwks.example.test/keys")
	if err != nil {
		t.Fatal(err)
	}
	origin, err := oidcJWKSOrigin(trust, jwks, approved)
	if err != nil || origin.Origin != "https://jwks.example.test" || origin.Mode != TransportTrustSystem {
		t.Fatalf("legacy JWKS origin = %+v, %v", origin, err)
	}
	if _, err := oidcJWKSOrigin(trust, jwks, nil); !errors.Is(err, ErrTransportTrustOriginDenied) {
		t.Fatalf("typed trust must deny a separate unapproved origin: %v", err)
	}
	delete(approved, jwks.Hostname())
	if _, err := oidcJWKSOrigin(trust, jwks, approved); !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("legacy trust must deny a separate unapproved host: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeOIDCStore struct {
	targets      []OIDCPolicyTarget
	publishCalls int
	refreshCalls int
	activeSnap   KeysetSnapshot
	clock        func() time.Time
	publishErr   error
	refreshErr   error
}

func (f *fakeOIDCStore) ListActiveOIDCPolicies(context.Context) ([]OIDCPolicyTarget, error) {
	return f.targets, nil
}

func (f *fakeOIDCStore) PublishOIDCKeyset(_ context.Context, req OIDCPublishRequest) (KeysetSnapshot, bool, error) {
	f.publishCalls++
	if f.publishErr != nil {
		return KeysetSnapshot{}, false, f.publishErr
	}
	checksum, err := ComputeSnapshotChecksum(req.Keys)
	if err != nil {
		return KeysetSnapshot{}, false, err
	}
	now := f.clock().UTC()
	stale := now.Add(req.FreshnessWindow)
	f.activeSnap = KeysetSnapshot{
		ProviderID:     req.ProviderID,
		PolicyVersion:  req.PolicyVersion,
		Generation:     req.ExpectedGeneration + 1,
		ChecksumSHA256: checksum,
		ConfirmedAt:    now,
		StaleAfter:     &stale,
		Keys:           req.Keys,
		CreatedAt:      now,
	}
	return f.activeSnap, false, nil
}

func (f *fakeOIDCStore) RefreshSnapshotFreshness(
	_ context.Context,
	providerID string,
	policyVersion, expectedGeneration int64,
	freshnessWindow time.Duration,
	_ string,
) (KeysetSnapshot, error) {
	f.refreshCalls++
	if f.refreshErr != nil {
		return KeysetSnapshot{}, f.refreshErr
	}
	if f.activeSnap.Generation != expectedGeneration {
		return KeysetSnapshot{}, ErrGenerationConflict
	}
	now := f.clock().UTC()
	stale := now.Add(freshnessWindow)
	f.activeSnap.ConfirmedAt = now
	f.activeSnap.StaleAfter = &stale
	return f.activeSnap, nil
}

func jsonResponse(status int, body string, etag string) *http.Response {
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json")
	if etag != "" {
		hdr.Set("ETag", etag)
	}
	return &http.Response{
		StatusCode: status,
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestSafeIPAllowed_BlocksPrivateLoopbackLinkLocalCGNATAndMappedV6(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"255.255.255.255",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"::ffff:100.64.1.1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if SafeIPAllowed(ip) {
			t.Errorf("SafeIPAllowed(%s) = true, want false", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"140.82.121.4",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if !SafeIPAllowed(ip) {
			t.Errorf("SafeIPAllowed(%s) = false, want true", s)
		}
	}
}

func TestOIDCSyncer_PublishConditional304AndPreserveFreshnessOnErrors(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwkObj, err := PublicKeyToJWK("k-oidc-1", "EdDSA", edPub)
	if err != nil {
		t.Fatal(err)
	}
	jwksRaw, err := json.Marshal(map[string]any{"keys": []any{jwkObj}})
	if err != nil {
		t.Fatal(err)
	}

	var mode string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch mode {
			case "ok":
				if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
					return jsonResponse(200, `{"issuer":"https://oidc.example.com","jwks_uri":"https://oidc.example.com/keys"}`, ""), nil
				}
				if r.Header.Get("If-None-Match") == `"etag-v1"` {
					return jsonResponse(304, "", `"etag-v1"`), nil
				}
				return jsonResponse(200, string(jwksRaw), `"etag-v1"`), nil
			case "redirect":
				resp := jsonResponse(302, "", "")
				resp.Header.Set("Location", "https://evil.example.com/keys")
				return resp, nil
			case "issuer_mismatch":
				return jsonResponse(200, `{"issuer":"https://other.example.com","jwks_uri":"https://oidc.example.com/keys"}`, ""), nil
			case "unpinned_jwks_host":
				return jsonResponse(200, `{"issuer":"https://oidc.example.com","jwks_uri":"https://evil.example.com/keys"}`, ""), nil
			case "private_key_leak":
				if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
					return jsonResponse(200, `{"issuer":"https://oidc.example.com","jwks_uri":"https://oidc.example.com/keys"}`, ""), nil
				}
				bad := map[string]any{}
				for k, v := range jwkObj {
					bad[k] = v
				}
				bad["d"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
				b, _ := json.Marshal(map[string]any{"keys": []any{bad}})
				return jsonResponse(200, string(b), `"etag-bad"`), nil
			case "server_500":
				return jsonResponse(500, `{"error":"boom"}`, ""), nil
			default:
				return jsonResponse(404, "", ""), nil
			}
		}),
	}

	store := &fakeOIDCStore{clock: func() time.Time { return now }}
	syncer, err := NewOIDCSyncer(OIDCSyncConfig{
		Store:           store,
		HTTPClient:      client,
		FreshnessWindow: 30 * time.Minute,
		Clock:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	target := OIDCPolicyTarget{
		ProviderID:    "wip_oidc1",
		AccountID:     "acc_1",
		Issuer:        "https://oidc.example.com",
		PolicyVersion: 1,
		SourceConfig: map[string]any{
			"discovery_url": "https://oidc.example.com/.well-known/openid-configuration",
		},
		AllowedAlgs:      []string{"EdDSA"},
		ActiveGeneration: 0,
	}

	// 1. Initial publish advances generation 0 -> 1.
	mode = "ok"
	out := syncer.SyncPolicy(context.Background(), target)
	if out.Err != nil || !out.Published || out.Generation != 1 || out.StaleAfter == nil {
		t.Fatalf("initial sync failed: %+v", out)
	}
	t1 := *out.StaleAfter
	target.ActiveGeneration = 1
	target.ChecksumSHA256 = store.activeSnap.ChecksumSHA256
	target.StaleAfter = &t1

	// 2. All hostile/broken responses MUST fail without mutating generation or stale_after.
	now = now.Add(5 * time.Minute)
	for _, failMode := range []string{"redirect", "issuer_mismatch", "unpinned_jwks_host", "private_key_leak", "server_500"} {
		mode = failMode
		prevPub := store.publishCalls
		prevRef := store.refreshCalls
		res := syncer.SyncPolicy(context.Background(), target)
		if res.Err == nil {
			t.Fatalf("mode %s unexpectedly succeeded", failMode)
		}
		if store.publishCalls != prevPub || store.refreshCalls != prevRef {
			t.Fatalf("mode %s mutated store", failMode)
		}
		if !store.activeSnap.StaleAfter.Equal(t1) {
			t.Fatalf("mode %s altered stale_after: got %v want %v", failMode, store.activeSnap.StaleAfter, t1)
		}
	}

	// 3. Literal loopback discovery_url is rejected pre-flight by SSRF check.
	badTarget := target
	badTarget.SourceConfig = map[string]any{"discovery_url": "https://127.0.0.1/.well-known/openid-configuration"}
	if res := syncer.SyncPolicy(context.Background(), badTarget); !errors.Is(res.Err, ErrUnsafeDestination) {
		t.Fatalf("loopback discovery_url expected ErrUnsafeDestination, got %v", res.Err)
	}

	// 4. Valid conditional 304 Not Modified refreshes stale_after via CAS without bumping generation.
	mode = "ok"
	now = now.Add(5 * time.Minute)
	res304 := syncer.SyncPolicy(context.Background(), target)
	if res304.Err != nil || !res304.NotModified || res304.Generation != 1 {
		t.Fatalf("conditional 304 sync failed: %+v", res304)
	}
	if !res304.StaleAfter.After(t1) {
		t.Fatalf("expected 304 refresh to advance stale_after past %v, got %v", t1, res304.StaleAfter)
	}
}
