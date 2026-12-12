// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package iorihistory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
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
	clientCertificate, clientRoots := historyClientIdentity(t, observedAt)

	for _, tc := range []struct {
		name          string
		flush         string
		change        func(*challenge, *proof)
		expect        bool
		foreignClient bool
	}{
		{name: "live replica promoted with verified checkpoint", flush: "0/10000", expect: true},
		{name: "client certificate from a different CA", flush: "0/10000", foreignClient: true},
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
				if req.Method != http.MethodPost || req.URL.Path != path || len(req.TLS.VerifiedChains) == 0 ||
					req.TLS.PeerCertificates[0].Subject.CommonName != "kaname-history-reader" {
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
			s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots, MinVersion: tls.VersionTLS13}
			s.StartTLS()
			defer s.Close()
			certificate := clientCertificate
			if tc.foreignClient {
				certificate, _ = historyClientIdentity(t, observedAt)
			}
			roots := x509.NewCertPool()
			roots.AddCert(s.Certificate())
			c, err := NewClient(Config{InstallationID: "test-installation", Origin: s.URL, SigningKey: publicKey,
				Timeout: time.Second, TLS: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}})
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

func historyClientIdentity(t *testing.T, now time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "history-client-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kaname-history-reader"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	clientDER, err := x509.CreateCertificate(rand.Reader, client, ca, clientKey, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{clientDER, caDER}, PrivateKey: clientPrivate}, roots
}
