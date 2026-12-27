// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxTransportTrustOrigins caps the number of approved HTTPS origins per policy/provider.
	MaxTransportTrustOrigins = 16
	// MaxCACertsPerOrigin caps the number of public CA PEM certificates per CUSTOM_CA origin.
	MaxCACertsPerOrigin = 16
	// MaxCACertPEMBytes caps the size of one CA PEM certificate entry.
	MaxCACertPEMBytes = 32 << 10
)

func DiscoveryOriginURL(issuer string, source map[string]any) string {
	if raw, ok := source["discovery_url"].(string); ok && strings.TrimSpace(raw) != "" {
		return strings.TrimSpace(raw)
	}
	return strings.TrimSpace(issuer)
}

// CanonicalOrigin validates and normalizes an exact HTTPS origin ("https://host"
// or "https://host:port" for non-default ports). Paths, queries, fragments,
// userinfo, and non-HTTPS schemes are rejected fail-closed.
func CanonicalOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: origin is required", ErrTransportTrustInvalid)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed origin %q", ErrTransportTrustInvalid, raw)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("%w: origin %q must use https scheme", ErrTransportTrustInvalid, raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: origin %q must not contain userinfo", ErrTransportTrustInvalid, raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: origin %q must not contain query or fragment", ErrTransportTrustInvalid, raw)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("%w: origin %q must not contain a path", ErrTransportTrustInvalid, raw)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("%w: origin %q missing host", ErrTransportTrustInvalid, raw)
	}
	port := strings.TrimSpace(u.Port())
	if port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%w: origin %q has invalid port", ErrTransportTrustInvalid, raw)
		}
		if n == 443 {
			port = ""
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return "https://" + host + ":" + port, nil
	}
	return "https://" + host, nil
}

// OriginOfURL extracts the canonical HTTPS origin ("https://host[:port]") from
// an HTTPS URL while rejecting non-HTTPS schemes and userinfo.
func OriginOfURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty HTTPS URL", ErrTransportTrustInvalid)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed URL", ErrTransportTrustInvalid)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%w: URL must be https without userinfo", ErrTransportTrustInvalid)
	}
	base := "https://" + u.Host
	return CanonicalOrigin(base)
}

// ParsePublicCACertificatePEM parses a single public X.509 CA certificate PEM,
// rejecting private keys, URLs, trailing garbage, malformed PEM, and non-CA leaf certs.
func ParsePublicCACertificatePEM(pemStr string) (*x509.Certificate, string, error) {
	trimmed := strings.TrimSpace(pemStr)
	if trimmed == "" {
		return nil, "", fmt.Errorf("%w: empty CA certificate PEM", ErrTransportTrustInvalid)
	}
	if len(trimmed) > MaxCACertPEMBytes {
		return nil, "", fmt.Errorf("%w: CA certificate PEM exceeds %d bytes", ErrTransportTrustInvalid, MaxCACertPEMBytes)
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return nil, "", fmt.Errorf("%w: URL is not allowed in caCertificatesPem", ErrTransportTrustInvalid)
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, "", fmt.Errorf("%w: invalid PEM encoding in caCertificatesPem", ErrTransportTrustInvalid)
	}
	if strings.Contains(strings.ToUpper(block.Type), "PRIVATE KEY") {
		return nil, "", fmt.Errorf("%w: private keys are forbidden in caCertificatesPem", ErrTransportTrustInvalid)
	}
	if block.Type != "CERTIFICATE" {
		return nil, "", fmt.Errorf("%w: unexpected PEM block type %q in caCertificatesPem", ErrTransportTrustInvalid, block.Type)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("%w: parse X.509 CA certificate: %v", ErrTransportTrustInvalid, err)
	}
	if !cert.IsCA {
		return nil, "", fmt.Errorf("%w: certificate in caCertificatesPem must be a CA certificate", ErrTransportTrustInvalid)
	}
	sum := sha256.Sum256(cert.Raw)
	return cert, hex.EncodeToString(sum[:]), nil
}

// NormalizeTransportTrust validates and canonicalizes transportTrust.origins[].
//
// Rules (kaname#1185 §3, ADR-0008):
//   - If allowTransportTrust is false (MANAGED_PUSH, PINNED, local SAML), any
//     non-empty transportTrust is rejected with ErrTransportTrustInvalid.
//   - If allowTransportTrust is true and no origins were supplied, defaultOriginURL
//     (if non-empty) produces a single implicit SYSTEM origin.
//   - Each origin must be unique and exact ("https://host[:port]").
//   - SYSTEM forbids caCertificatesPem; CUSTOM_CA requires >=1 valid public CA PEM
//     certificates and computes deterministic sorted SHA-256 thumbprints.
func NormalizeTransportTrust(in TransportTrust, defaultOriginURL string, allowTransportTrust bool) (TransportTrust, error) {
	if !allowTransportTrust {
		if len(in.Origins) > 0 {
			return TransportTrust{}, fmt.Errorf("%w: transportTrust is forbidden for trust modes or SAML configurations without outbound HTTPS fetch", ErrTransportTrustInvalid)
		}
		return TransportTrust{}, nil
	}
	if len(in.Origins) == 0 {
		if strings.TrimSpace(defaultOriginURL) == "" {
			return TransportTrust{}, nil
		}
		defOrigin, err := OriginOfURL(defaultOriginURL)
		if err != nil {
			return TransportTrust{}, err
		}
		return TransportTrust{
			Origins: []TransportTrustOrigin{
				{
					Origin: defOrigin,
					Mode:   TransportTrustSystem,
				},
			},
		}, nil
	}
	if len(in.Origins) > MaxTransportTrustOrigins {
		return TransportTrust{}, fmt.Errorf("%w: transportTrust.origins exceeds limit %d", ErrTransportTrustInvalid, MaxTransportTrustOrigins)
	}

	seen := make(map[string]struct{}, len(in.Origins))
	out := make([]TransportTrustOrigin, 0, len(in.Origins))
	for _, raw := range in.Origins {
		origin, err := CanonicalOrigin(raw.Origin)
		if err != nil {
			return TransportTrust{}, err
		}
		if _, dup := seen[origin]; dup {
			return TransportTrust{}, fmt.Errorf("%w: duplicate transportTrust origin %q", ErrTransportTrustInvalid, origin)
		}
		seen[origin] = struct{}{}
		if !raw.Mode.Valid() {
			return TransportTrust{}, fmt.Errorf("%w: origin %q has invalid mode %q", ErrTransportTrustInvalid, origin, raw.Mode)
		}
		norm := TransportTrustOrigin{
			Origin: origin,
			Mode:   raw.Mode,
		}
		switch raw.Mode {
		case TransportTrustSystem:
			if len(raw.CACertificatesPEM) > 0 {
				return TransportTrust{}, fmt.Errorf("%w: origin %q in SYSTEM mode must not supply caCertificatesPem", ErrTransportTrustInvalid, origin)
			}
		case TransportTrustCustomCA:
			if len(raw.CACertificatesPEM) == 0 {
				return TransportTrust{}, fmt.Errorf("%w: origin %q in CUSTOM_CA mode requires at least one public CA PEM", ErrTransportTrustInvalid, origin)
			}
			if len(raw.CACertificatesPEM) > MaxCACertsPerOrigin {
				return TransportTrust{}, fmt.Errorf("%w: origin %q exceeds max %d CA certificates", ErrTransportTrustInvalid, origin, MaxCACertsPerOrigin)
			}
			type certEntry struct {
				thumb string
				pem   string
			}
			entries := make([]certEntry, 0, len(raw.CACertificatesPEM))
			seenThumb := make(map[string]struct{}, len(raw.CACertificatesPEM))
			for _, pemStr := range raw.CACertificatesPEM {
				_, thumb, perr := ParsePublicCACertificatePEM(pemStr)
				if perr != nil {
					return TransportTrust{}, perr
				}
				if _, dupThumb := seenThumb[thumb]; dupThumb {
					continue
				}
				seenThumb[thumb] = struct{}{}
				entries = append(entries, certEntry{
					thumb: thumb,
					pem:   strings.TrimSpace(pemStr) + "\n",
				})
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].thumb < entries[j].thumb })
			norm.CACertificatesPEM = make([]string, len(entries))
			norm.CACertificateThumbprintsSHA256 = make([]string, len(entries))
			for i, e := range entries {
				norm.CACertificatesPEM[i] = e.pem
				norm.CACertificateThumbprintsSHA256[i] = e.thumb
			}
		}
		out = append(out, norm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Origin < out[j].Origin })
	return TransportTrust{Origins: out}, nil
}

// HasCustomCA reports whether any approved origin uses CUSTOM_CA.
func (t TransportTrust) HasCustomCA() bool {
	for _, o := range t.Origins {
		if o.Mode == TransportTrustCustomCA {
			return true
		}
	}
	return false
}

// DigestItems returns the canonical sorted transport-trust items included in
// WORKLOAD policyDigest and HUMAN_LOGIN config revision hashing.
func (t TransportTrust) DigestItems() []TransportTrustDigestItem {
	if len(t.Origins) == 0 {
		return nil
	}
	items := make([]TransportTrustDigestItem, 0, len(t.Origins))
	for _, o := range t.Origins {
		thumbs := append([]string(nil), o.CACertificateThumbprintsSHA256...)
		sort.Strings(thumbs)
		items = append(items, TransportTrustDigestItem{
			Origin:                         o.Origin,
			Mode:                           o.Mode,
			CACertificateThumbprintsSHA256: thumbs,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Origin < items[j].Origin })
	return items
}

// OriginPolicy resolves the approved TransportTrustOrigin matching rawURL's exact
// HTTPS origin. Any undeclared origin is rejected fail-closed.
func (t TransportTrust) OriginPolicy(rawURL string) (TransportTrustOrigin, error) {
	origin, err := OriginOfURL(rawURL)
	if err != nil {
		return TransportTrustOrigin{}, err
	}
	for _, o := range t.Origins {
		if o.Origin == origin {
			return o, nil
		}
	}
	return TransportTrustOrigin{}, fmt.Errorf("%w: origin %q is not approved in transportTrust.origins", ErrTransportTrustOriginDenied, origin)
}

// BuildOriginTLSConfig builds a strict TLS >= 1.2 client config for origin.
// CUSTOM_CA builds an isolated x509.CertPool containing ONLY origin.CACertificatesPEM
// with zero fallback to system root certificates.
func BuildOriginTLSConfig(origin TransportTrustOrigin) (*tls.Config, error) {
	if !origin.Mode.Valid() {
		return nil, fmt.Errorf("%w: invalid transportTrust mode %q", ErrTransportTrustInvalid, origin.Mode)
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
	switch origin.Mode {
	case TransportTrustSystem:
		if len(origin.CACertificatesPEM) > 0 {
			return nil, fmt.Errorf("%w: SYSTEM mode cannot carry custom CA certificates", ErrTransportTrustInvalid)
		}
		// RootCAs == nil instructs crypto/tls to verify exclusively against system roots.
		cfg.RootCAs = nil
	case TransportTrustCustomCA:
		if len(origin.CACertificatesPEM) == 0 {
			return nil, fmt.Errorf("%w: CUSTOM_CA mode requires at least one CA certificate", ErrTransportTrustInvalid)
		}
		pool := x509.NewCertPool()
		for _, pemStr := range origin.CACertificatesPEM {
			cert, _, err := ParsePublicCACertificatePEM(pemStr)
			if err != nil {
				return nil, err
			}
			pool.AddCert(cert)
		}
		// Isolated pool ONLY: never merge with x509.SystemCertPool().
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// BuildOriginHTTPClient creates an isolated SSRF-hardened, redirect-refusing
// HTTP client pinned to one TransportTrustOrigin. When dialContext is nil,
// every resolved IP is validated against SafeIPAllowed before dialing.
func BuildOriginHTTPClient(
	origin TransportTrustOrigin,
	timeout time.Duration,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) (*http.Client, error) {
	tlsCfg, err := BuildOriginTLSConfig(origin)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if dialContext == nil {
		dialer := &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}
		dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, serr := net.SplitHostPort(addr)
			if serr != nil {
				return nil, fmt.Errorf("%w: invalid dial address", ErrUnsafeDestination)
			}
			if ip, perr := netip.ParseAddr(host); perr == nil {
				if !SafeIPAllowed(ip) {
					return nil, fmt.Errorf("%w: literal IP address rejected", ErrUnsafeDestination)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
			ips, lerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lerr != nil {
				return nil, fmt.Errorf("workloadfed: resolve OIDC host: %w", lerr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: empty DNS answer", ErrUnsafeDestination)
			}
			for _, ip := range ips {
				if !SafeIPAllowed(ip) {
					return nil, fmt.Errorf("%w: resolved IP address rejected", ErrUnsafeDestination)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
		}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext:           dialContext,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectForbidden
		},
	}, nil
}
