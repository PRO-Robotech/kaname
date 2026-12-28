// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseJWKSet_ValidAllAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	j1, err := PublicKeyToJWK("kid-rsa", "RS256", &rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	j2, err := PublicKeyToJWK("kid-ec", "ES256", &ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	j3, err := PublicKeyToJWK("kid-ed", "EdDSA", edPub)
	if err != nil {
		t.Fatal(err)
	}
	j3["key_ops"] = []string{"verify"}

	raw, err := json.Marshal(map[string]any{"keys": []any{j1, j2, j3}})
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := ParseJWKSet(raw, []string{"RS256", "ES256", "EdDSA"})
	if err != nil {
		t.Fatalf("ParseJWKSet failed: %v", err)
	}
	if len(parsed) != 3 {
		t.Fatalf("got %d keys, want 3", len(parsed))
	}
	wantThumbs := map[string]string{}
	wantThumbs["kid-rsa"], _ = JWKThumbprintSHA256(&rsaKey.PublicKey)
	wantThumbs["kid-ec"], _ = JWKThumbprintSHA256(&ecKey.PublicKey)
	wantThumbs["kid-ed"], _ = JWKThumbprintSHA256(edPub)
	for _, k := range parsed {
		if k.ThumbprintSHA256 != wantThumbs[k.KID] {
			t.Errorf("kid %s thumbprint=%s want=%s", k.KID, k.ThumbprintSHA256, wantThumbs[k.KID])
		}
		if _, err := ParsePublicKeyPEM(k.PublicKeyPEM, k.Algorithm); err != nil {
			t.Errorf("kid %s produced unparseable PEM: %v", k.KID, err)
		}
	}
}

func TestParseJWKSet_RejectsUnsafeInputs(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	baseJWK := func() map[string]any {
		m, err := PublicKeyToJWK("k1", "EdDSA", edPub)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	cases := []struct {
		name string
		raw  []byte
		algs []string
	}{
		{
			name: "empty keys array",
			raw:  []byte(`{"keys":[]}`),
			algs: []string{"EdDSA"},
		},
		{
			name: "duplicate JSON key in root",
			raw:  []byte(`{"keys":[],"keys":[]}`),
			algs: []string{"EdDSA"},
		},
		{
			name: "duplicate JSON key inside JWK",
			raw:  []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"k1","kid":"k2","x":"` + base64.RawURLEncoding.EncodeToString(edPub) + `"}]}`),
			algs: []string{"EdDSA"},
		},
		{
			name: "private parameter d rejected",
			raw: func() []byte {
				j := baseJWK()
				j["d"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
				b, _ := json.Marshal(map[string]any{"keys": []any{j}})
				return b
			}(),
			algs: []string{"EdDSA"},
		},
		{
			name: "symmetric parameter k rejected",
			raw:  []byte(`{"keys":[{"kty":"oct","alg":"HS256","kid":"k1","k":"AAAA"}]}`),
			algs: []string{"EdDSA"},
		},
		{
			name: "non-sig use rejected",
			raw: func() []byte {
				j := baseJWK()
				j["use"] = "enc"
				b, _ := json.Marshal(map[string]any{"keys": []any{j}})
				return b
			}(),
			algs: []string{"EdDSA"},
		},
		{
			name: "key_ops sign rejected",
			raw: func() []byte {
				j := baseJWK()
				j["key_ops"] = []string{"verify", "sign"}
				b, _ := json.Marshal(map[string]any{"keys": []any{j}})
				return b
			}(),
			algs: []string{"EdDSA"},
		},
		{
			name: "disallowed algorithm by policy",
			raw: func() []byte {
				b, _ := json.Marshal(map[string]any{"keys": []any{baseJWK()}})
				return b
			}(),
			algs: []string{"ES256"},
		},
		{
			name: "duplicate kid across keys",
			raw: func() []byte {
				b, _ := json.Marshal(map[string]any{"keys": []any{baseJWK(), baseJWK()}})
				return b
			}(),
			algs: []string{"EdDSA"},
		},
		{
			name: "exceeds max keys per snapshot",
			raw: func() []byte {
				keys := make([]any, 0, MaxKeysPerSnapshot+1)
				for i := 0; i <= MaxKeysPerSnapshot; i++ {
					j := baseJWK()
					j["kid"] = fmt.Sprintf("k-%d", i)
					keys = append(keys, j)
				}
				b, _ := json.Marshal(map[string]any{"keys": keys})
				return b
			}(),
			algs: []string{"EdDSA"},
		},
		{
			name: "off-curve EC P-256 point rejected",
			raw: func() []byte {
				zeros := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
				j := map[string]any{
					"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "bad-ec",
					"x": zeros, "y": zeros,
				}
				b, _ := json.Marshal(map[string]any{"keys": []any{j}})
				return b
			}(),
			algs: []string{"ES256"},
		},
		{
			name: "excessive nesting depth rejected",
			raw:  []byte(`{"keys":[{"extra":` + strings.Repeat(`[`, MaxJSONDepth+2) + `1` + strings.Repeat(`]`, MaxJSONDepth+2) + `}]}`),
			algs: []string{"EdDSA"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseJWKSet(tc.raw, tc.algs); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument for %s, got %v", tc.name, err)
			}
		})
	}
}
