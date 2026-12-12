// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package iorihistory

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConfirmBindsIndependentFenceToLivePrimary(t *testing.T) {
	publicKey, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	observedAt := time.Now().UTC().Truncate(time.Microsecond)
	primary := Primary{SystemIdentifier: "987654321", DatabaseOID: 11, BootstrapTimeline: "00000001",
		BootstrappedAt: observedAt.Add(-2 * time.Hour), Timeline: "00000002", StartedAt: observedAt.Add(-time.Hour)}
	open := Fence{Active: true, Generation: "2", Revision: "10", Primary: primary,
		CheckpointDigest: "sha256:" + strings.Repeat("a", 64), MinimumFlushLSN: "0/10000"}

	for _, tc := range []struct {
		name   string
		flush  string
		change func(*challenge, *proof)
		expect bool
	}{
		{name: "live replica promoted with verified checkpoint", flush: "0/10000", expect: true},
		{name: "local history trails the verified checkpoint", flush: "0/FFFF"},
		{name: "closed operator record", flush: "0/10000", change: func(_ *challenge, p *proof) { p.Fence.Active = false }},
		{name: "fence for previous process", flush: "0/10000", change: func(_ *challenge, p *proof) {
			p.Fence.Primary.StartedAt = p.Fence.Primary.StartedAt.Add(-time.Second)
		}},
		{name: "different database bootstrap", flush: "0/10000", change: func(_ *challenge, p *proof) {
			p.Fence.Primary.BootstrappedAt = p.Fence.Primary.BootstrappedAt.Add(time.Second)
		}},
		{name: "reply for another challenge", flush: "0/10000", change: func(c *challenge, _ *proof) { c.Nonce = "old" }},
		{name: "old signed observation", flush: "0/10000", change: func(_ *challenge, p *proof) {
			p.ObservedAt = p.ObservedAt.Add(-time.Minute)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodPost || req.URL.Path != path || len(req.TLS.PeerCertificates) != 1 {
					t.Error("expected the protected confirmation route")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var input challenge
				if err := json.NewDecoder(req.Body).Decode(&input); err != nil ||
					input.InstallationID != "test-installation" || input.Primary != primary {
					t.Errorf("unexpected challenge: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reply := proof{Fence: open, ObservedAt: time.Now().UTC()}
				if tc.change != nil {
					tc.change(&input, &reply)
				}
				message, err := signingBytes(input, reply.Fence, reply.ObservedAt)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				reply.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, message))
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			}))
			s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
			s.StartTLS()
			defer s.Close()
			roots := x509.NewCertPool()
			roots.AddCert(s.Certificate())
			c, err := NewClient(Config{InstallationID: "test-installation", Origin: s.URL, SigningKey: publicKey,
				Timeout: time.Second, TLS: &tls.Config{RootCAs: roots, Certificates: s.TLS.Certificates, MinVersion: tls.VersionTLS13}})
			if err != nil {
				t.Fatal(err)
			}
			fence, err := c.Confirm(t.Context(), primary, tc.flush)
			if tc.expect {
				if err != nil || fence != open {
					t.Fatalf("valid owner returned %v, %v", fence, err)
				}
			} else if fence != (Fence{}) || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("uncertain history returned %v, %v", fence, err)
			}
		})
	}
}
