// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type testPKI struct {
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    string
	caThumb  string
	leafCert tls.Certificate
	leafX509 *x509.Certificate
	leafPEM  string
	privPEM  string
}

func makeTestPKI(t *testing.T, cn string, dnsNames []string, notBefore, notAfter time.Time) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + " CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	_, thumb, err := ParsePublicCACertificatePEM(caPEM)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leafX509, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	tlsCert, err := tls.X509KeyPair([]byte(leafPEM), []byte(privPEM))
	require.NoError(t, err)

	return testPKI{
		caCert:   caCert,
		caKey:    caKey,
		caPEM:    caPEM,
		caThumb:  thumb,
		leafCert: tlsCert,
		leafX509: leafX509,
		leafPEM:  leafPEM,
		privPEM:  privPEM,
	}
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443}
}

type memPipeHalf struct {
	rCh    chan []byte
	wCh    chan []byte
	rem    []byte
	closed chan struct{}
	once   sync.Once
}

func newBufferedPipe() (net.Conn, net.Conn) {
	aToB := make(chan []byte, 256)
	bToA := make(chan []byte, 256)
	closed := make(chan struct{})
	return &memPipeHalf{rCh: bToA, wCh: aToB, closed: closed},
		&memPipeHalf{rCh: aToB, wCh: bToA, closed: closed}
}

func (c *memPipeHalf) Read(p []byte) (int, error) {
	if len(c.rem) > 0 {
		n := copy(p, c.rem)
		c.rem = c.rem[n:]
		return n, nil
	}
	select {
	case chunk := <-c.rCh:
		n := copy(p, chunk)
		if n < len(chunk) {
			c.rem = chunk[n:]
		}
		return n, nil
	case <-c.closed:
		select {
		case chunk := <-c.rCh:
			n := copy(p, chunk)
			if n < len(chunk) {
				c.rem = chunk[n:]
			}
			return n, nil
		default:
			return 0, net.ErrClosed
		}
	}
}

func (c *memPipeHalf) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case c.wCh <- cp:
		return len(p), nil
	}
}

func (c *memPipeHalf) Close() error {
	c.once.Do(func() {
		select {
		case <-c.closed:
		default:
			close(c.closed)
		}
	})
	return nil
}

func (c *memPipeHalf) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 443}
}
func (c *memPipeHalf) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443}
}
func (c *memPipeHalf) SetDeadline(time.Time) error      { return nil }
func (c *memPipeHalf) SetReadDeadline(time.Time) error  { return nil }
func (c *memPipeHalf) SetWriteDeadline(time.Time) error { return nil }

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := newBufferedPipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

func startPipeTLSServer(t *testing.T, handler http.Handler, certFunc func() tls.Certificate) *pipeListener {
	t.Helper()
	ln := newPipeListener()
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := certFunc()
			return &c, nil
		},
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln
}

func makeTestJWKS(t *testing.T, kid string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	raw, err := k.PublicKey.Bytes()
	require.NoError(t, err)
	doc := map[string]any{
		"keys": []map[string]any{
			{
				"kty": "EC",
				"crv": "P-256",
				"alg": "ES256",
				"use": "sig",
				"kid": kid,
				"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
				"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
			},
		},
	}
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	return b
}

type memOIDCSyncStore struct {
	mu           sync.Mutex
	snapshots    map[string]KeysetSnapshot
	publishCalls int
	refreshCalls int
}

func (s *memOIDCSyncStore) ListActiveOIDCPolicies(context.Context) ([]OIDCPolicyTarget, error) {
	return nil, nil
}

func (s *memOIDCSyncStore) PublishOIDCKeyset(_ context.Context, req OIDCPublishRequest) (KeysetSnapshot, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishCalls++
	sum, err := ComputeSnapshotChecksum(req.Keys)
	if err != nil {
		return KeysetSnapshot{}, false, err
	}
	stale := time.Now().UTC().Add(req.FreshnessWindow)
	snap := KeysetSnapshot{
		ProviderID:     req.ProviderID,
		PolicyVersion:  req.PolicyVersion,
		Generation:     req.ExpectedGeneration + 1,
		ChecksumSHA256: sum,
		ConfirmedAt:    time.Now().UTC(),
		StaleAfter:     &stale,
		Keys:           req.Keys,
	}
	if s.snapshots == nil {
		s.snapshots = make(map[string]KeysetSnapshot)
	}
	s.snapshots[fmt.Sprintf("%s:%d", req.ProviderID, req.PolicyVersion)] = snap
	return snap, false, nil
}

func (s *memOIDCSyncStore) RefreshSnapshotFreshness(
	_ context.Context,
	providerID string,
	policyVersion, expectedGeneration int64,
	freshnessWindow time.Duration,
	_ string,
) (KeysetSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshCalls++
	stale := time.Now().UTC().Add(freshnessWindow)
	return KeysetSnapshot{
		ProviderID:    providerID,
		PolicyVersion: policyVersion,
		Generation:    expectedGeneration,
		ConfirmedAt:   time.Now().UTC(),
		StaleAfter:    &stale,
	}, nil
}

func TestNormalizeTransportTrustValidation(t *testing.T) {
	now := time.Now()
	ca1 := makeTestPKI(t, "idp.example.org", []string{"idp.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))

	// Forbidden for MANAGED_PUSH / PINNED / local SAML
	_, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustSystem}},
	}, "", false)
	require.ErrorIs(t, err, ErrTransportTrustInvalid)

	// Empty allowed when forbidden
	empty, err := NormalizeTransportTrust(TransportTrust{}, "", false)
	require.NoError(t, err)
	require.Empty(t, empty.Origins)

	// Implicit SYSTEM origin when omitted for HTTPS source
	imp, err := NormalizeTransportTrust(TransportTrust{}, "https://IDP.Example.Org:443/.well-known/openid-configuration", true)
	require.NoError(t, err)
	require.Len(t, imp.Origins, 1)
	require.Equal(t, "https://idp.example.org", imp.Origins[0].Origin)
	require.Equal(t, TransportTrustSystem, imp.Origins[0].Mode)

	// Reject SYSTEM with custom certs
	_, err = NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustSystem, CACertificatesPEM: []string{ca1.caPEM}}},
	}, "", true)
	require.ErrorIs(t, err, ErrTransportTrustInvalid)

	// Reject CUSTOM_CA without certs, with private key, with URL, with leaf (non-CA) cert
	for _, badPEM := range [][]string{
		nil,
		{""},
		{"https://idp.example.org/ca.pem"},
		{ca1.privPEM},
		{ca1.leafPEM},
	} {
		_, err = NormalizeTransportTrust(TransportTrust{
			Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: badPEM}},
		}, "", true)
		require.ErrorIs(t, err, ErrTransportTrustInvalid)
	}

	// Reject non-HTTPS, path, userinfo, duplicate origin
	for _, badOrigin := range []string{
		"http://idp.example.org",
		"https://idp.example.org/path",
		"https://user:pass@idp.example.org",
		"https://idp.example.org?x=1",
	} {
		_, err = NormalizeTransportTrust(TransportTrust{
			Origins: []TransportTrustOrigin{{Origin: badOrigin, Mode: TransportTrustSystem}},
		}, "", true)
		require.ErrorIs(t, err, ErrTransportTrustInvalid)
	}
	_, err = NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{
			{Origin: "https://idp.example.org", Mode: TransportTrustSystem},
			{Origin: "https://IDP.EXAMPLE.ORG:443", Mode: TransportTrustSystem},
		},
	}, "", true)
	require.ErrorIs(t, err, ErrTransportTrustInvalid)

	// Valid CUSTOM_CA computes canonical thumbprints
	norm, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca1.caPEM}}},
	}, "", true)
	require.NoError(t, err)
	require.Equal(t, []string{ca1.caThumb}, norm.Origins[0].CACertificateThumbprintsSHA256)
}

func TestPolicyDigestIncludesPinnedKeysAndTransportTrust(t *testing.T) {
	now := time.Now()
	ca1 := makeTestPKI(t, "idp.example.org", []string{"idp.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))
	ca2 := makeTestPKI(t, "idp.example.org", []string{"idp.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))

	// PINNED: K1 vs K1+K2 vs K2 must produce distinct digests; order-independent.
	k1 := PinnedKeyDigestItem{ThumbprintSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Algorithm: "ES256"}
	k2 := PinnedKeyDigestItem{ThumbprintSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Algorithm: "ES256"}

	dK1, err := ComputePolicyDigest(PolicyDigestInput{
		Issuer: "https://k8s.local", Profile: ProfileKubernetes, AssertionAudience: "aud-1",
		TrustMode: TrustModePinned, AllowedAlgorithms: []string{"ES256"},
		MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		PinnedKeys: []PinnedKeyDigestItem{k1},
	})
	require.NoError(t, err)
	dK12A, err := ComputePolicyDigest(PolicyDigestInput{
		Issuer: "https://k8s.local", Profile: ProfileKubernetes, AssertionAudience: "aud-1",
		TrustMode: TrustModePinned, AllowedAlgorithms: []string{"ES256"},
		MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		PinnedKeys: []PinnedKeyDigestItem{k1, k2},
	})
	require.NoError(t, err)
	dK12B, err := ComputePolicyDigest(PolicyDigestInput{
		Issuer: "https://k8s.local", Profile: ProfileKubernetes, AssertionAudience: "aud-1",
		TrustMode: TrustModePinned, AllowedAlgorithms: []string{"ES256"},
		MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		PinnedKeys: []PinnedKeyDigestItem{k2, k1},
	})
	require.NoError(t, err)
	dK2, err := ComputePolicyDigest(PolicyDigestInput{
		Issuer: "https://k8s.local", Profile: ProfileKubernetes, AssertionAudience: "aud-1",
		TrustMode: TrustModePinned, AllowedAlgorithms: []string{"ES256"},
		MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
		PinnedKeys: []PinnedKeyDigestItem{k2},
	})
	require.NoError(t, err)
	require.Equal(t, dK12A, dK12B)
	require.NotEqual(t, dK1, dK12A)
	require.NotEqual(t, dK12A, dK2)
	require.NotEqual(t, dK1, dK2)

	// OIDC_JWKS: CA1 vs CA1+CA2 vs CA2 produces distinct policyDigest without changing signing keys.
	t1, err := NormalizeTransportTrust(TransportTrust{Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca1.caPEM}}}}, "", true)
	require.NoError(t, err)
	t12, err := NormalizeTransportTrust(TransportTrust{Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca1.caPEM, ca2.caPEM}}}}, "", true)
	require.NoError(t, err)
	t2, err := NormalizeTransportTrust(TransportTrust{Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca2.caPEM}}}}, "", true)
	require.NoError(t, err)

	base := PolicyDigestInput{
		Issuer: "https://idp.example.org", Profile: ProfileGitLabCI, AssertionAudience: "aud-oidc",
		TrustMode: TrustModeOIDCJWKS, AllowedAlgorithms: []string{"ES256"},
		MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
	}
	base.TransportTrust = t1.DigestItems()
	dT1, err := ComputePolicyDigest(base)
	require.NoError(t, err)
	base.TransportTrust = t12.DigestItems()
	dT12, err := ComputePolicyDigest(base)
	require.NoError(t, err)
	base.TransportTrust = t2.DigestItems()
	dT2, err := ComputePolicyDigest(base)
	require.NoError(t, err)
	require.NotEqual(t, dT1, dT12)
	require.NotEqual(t, dT12, dT2)
	require.NotEqual(t, dT1, dT2)
}

func TestOIDCSyncerTransportTrustCustomCAAndIndependentCARotation(t *testing.T) {
	now := time.Now()
	ca1 := makeTestPKI(t, "idp.example.org", []string{"idp.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))
	ca2 := makeTestPKI(t, "idp.example.org", []string{"idp.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))
	expired := makeTestPKI(t, "idp.example.org", []string{"idp.example.org"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	wrongSAN := makeTestPKI(t, "other.example.org", []string{"other.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))
	jwksCA := makeTestPKI(t, "jwks.example.org", []string{"jwks.example.org"}, now.Add(-time.Hour), now.Add(time.Hour))

	var certMu sync.RWMutex
	activeCert := ca1.leafCert
	setCert := func(c tls.Certificate) {
		certMu.Lock()
		activeCert = c
		certMu.Unlock()
	}
	getCert := func() tls.Certificate {
		certMu.RLock()
		defer certMu.RUnlock()
		return activeCert
	}

	jwksBytes := makeTestJWKS(t, "kid-1")
	var jwksURL string
	jwksURL = "https://idp.example.org/jwks"

	idpMux := http.NewServeMux()
	idpMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   "https://idp.example.org",
			"jwks_uri": jwksURL,
		})
	})
	idpMux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(jwksBytes)
	})
	idpMux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://idp.example.org/.well-known/openid-configuration", http.StatusFound)
	})

	jwksMux := http.NewServeMux()
	jwksMux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes)
	})

	idpLn := startPipeTLSServer(t, idpMux, getCert)
	jwksLn := startPipeTLSServer(t, jwksMux, func() tls.Certificate { return jwksCA.leafCert })

	dialByHost := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		switch host {
		case "idp.example.org":
			return idpLn.DialContext(ctx, network, addr)
		case "jwks.example.org":
			return jwksLn.DialContext(ctx, network, addr)
		default:
			return nil, fmt.Errorf("unexpected host %q", host)
		}
	}

	store := &memOIDCSyncStore{}
	syncer, err := NewOIDCSyncer(OIDCSyncConfig{
		Store:       store,
		DialContext: dialByHost,
	})
	require.NoError(t, err)

	ctx := context.Background()

	// 1. SYSTEM mode against private CA1 must FAIL (zero fallback / private CA not in system roots) and NOT publish.
	trustSystem, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustSystem}},
	}, "", true)
	require.NoError(t, err)
	out := syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 1, PolicyDigest: "sha256:sys",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustSystem, AllowedAlgs: []string{"ES256"},
	})
	require.Error(t, out.Err)
	require.Zero(t, store.publishCalls)

	// 2. Wrong CA (CA2) must FAIL.
	trustCA2, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca2.caPEM}}},
	}, "", true)
	require.NoError(t, err)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-b", ProviderID: "wip_b", PolicyVersion: 1, PolicyDigest: "sha256:ca2",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA2, AllowedAlgs: []string{"ES256"},
	})
	require.Error(t, out.Err)

	// 3. Trusted CUSTOM_CA(CA1) succeeds (Account A isolated from Account B!).
	trustCA1, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca1.caPEM}}},
	}, "", true)
	require.NoError(t, err)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 1, PolicyDigest: "sha256:ca1",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA1, AllowedAlgs: []string{"ES256"},
	})
	require.NoError(t, out.Err)
	require.True(t, out.Published)
	require.Equal(t, int64(1), out.Generation)

	// 4. Expired cert and SAN mismatch fail even when signed by trusted CA.
	trustExp, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{expired.caPEM}}},
	}, "", true)
	require.NoError(t, err)
	setCert(expired.leafCert)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 2, PolicyDigest: "sha256:exp",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustExp, AllowedAlgs: []string{"ES256"},
	})
	require.Error(t, out.Err)

	trustSAN, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{wrongSAN.caPEM}}},
	}, "", true)
	require.NoError(t, err)
	setCert(wrongSAN.leafCert)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 3, PolicyDigest: "sha256:san",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustSAN, AllowedAlgs: []string{"ES256"},
	})
	require.Error(t, out.Err)

	// 5. Redirect is refused fail-closed.
	setCert(ca1.leafCert)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 4, PolicyDigest: "sha256:redir",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/redirect"},
		TransportTrust: trustCA1, AllowedAlgs: []string{"ES256"},
	})
	require.Error(t, out.Err)
	require.True(t, errors.Is(out.Err, ErrRedirectForbidden))

	// 6. Independent CA rotation CA1 -> CA1+CA2 -> CA2 without rotating signing key K1.
	trustCA12, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca1.caPEM, ca2.caPEM}}},
	}, "", true)
	require.NoError(t, err)
	// Overlap policy accepts CA1 leaf:
	setCert(ca1.leafCert)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 5, PolicyDigest: "sha256:ca12",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA12, AllowedAlgs: []string{"ES256"},
	})
	require.NoError(t, out.Err)
	// Server rotates leaf to CA2; overlap policy still trusts it with same signing key:
	setCert(ca2.leafCert)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 5, PolicyDigest: "sha256:ca12",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA12, AllowedAlgs: []string{"ES256"}, ActiveGeneration: 1,
	})
	require.NoError(t, out.Err)
	// Final policy trusts ONLY CA2: succeeds on CA2, rejects CA1 on fresh TLS handshake!
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 6, PolicyDigest: "sha256:ca2-final",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA2, AllowedAlgs: []string{"ES256"},
	})
	require.NoError(t, out.Err)
	setCert(ca1.leafCert)
	syncer.EvictScope("acc-a", "wip_a")
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 6, PolicyDigest: "sha256:ca2-final",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA2, AllowedAlgs: []string{"ES256"},
	})
	require.Error(t, out.Err)

	// 7. Separate JWKS origin must be explicitly approved in transportTrust.origins[].
	jwksURL = "https://jwks.example.org/keys"
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 7, PolicyDigest: "sha256:jwks-unapproved",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustCA1, AllowedAlgs: []string{"ES256"},
	})
	require.ErrorIs(t, out.Err, ErrTransportTrustOriginDenied)

	trustBothOrigins, err := NormalizeTransportTrust(TransportTrust{
		Origins: []TransportTrustOrigin{
			{Origin: "https://idp.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{ca1.caPEM}},
			{Origin: "https://jwks.example.org", Mode: TransportTrustCustomCA, CACertificatesPEM: []string{jwksCA.caPEM}},
		},
	}, "", true)
	require.NoError(t, err)
	out = syncer.SyncPolicy(ctx, OIDCPolicyTarget{
		AccountID: "acc-a", ProviderID: "wip_a", PolicyVersion: 8, PolicyDigest: "sha256:jwks-approved",
		Issuer: "https://idp.example.org", SourceConfig: map[string]any{"discovery_url": "https://idp.example.org/.well-known/openid-configuration"},
		TransportTrust: trustBothOrigins, AllowedAlgs: []string{"ES256"},
	})
	require.NoError(t, out.Err)
	require.True(t, out.Published)

	// 8. ProbeOIDCEndpoint separates TLS, metadata, and keys outcomes with verified CA thumbprints.
	tlsOut, metaOut, keysOut := ProbeOIDCEndpoint(ctx, "https://idp.example.org", "https://idp.example.org/.well-known/openid-configuration", []string{"ES256"}, trustBothOrigins, dialByHost)
	require.Equal(t, "PASSED", tlsOut.Status)
	require.Equal(t, []string{ca1.caThumb}, tlsOut.VerifiedCAThumbprintsSHA256)
	require.Equal(t, "PASSED", metaOut.Status)
	require.Equal(t, "PASSED", keysOut.Status)
	require.Equal(t, []string{jwksCA.caThumb}, keysOut.VerifiedCAThumbprintsSHA256)
	require.Equal(t, 1, keysOut.KeyCount)

	// 9. Private network IP remains blocked by default SafeIPAllowed dialer even with CUSTOM_CA.
	privateClient, err := BuildOriginHTTPClient(trustCA1.Origins[0], 2*time.Second, nil)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1/.well-known/openid-configuration", nil)
	require.NoError(t, err)
	_, err = privateClient.Do(req)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrUnsafeDestination)
}
