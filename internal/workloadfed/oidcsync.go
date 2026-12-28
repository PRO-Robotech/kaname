// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrRedirectForbidden is returned when an OIDC_JWKS discovery or JWKS fetch
// receives an HTTP 3xx redirect.
var ErrRedirectForbidden = errors.New("workloadfed: HTTP redirects are forbidden for OIDC_JWKS sync")

// ErrUnsafeDestination is returned when an OIDC_JWKS target URL or resolved IP
// violates HTTPS pinning or SSRF destination rules.
var ErrUnsafeDestination = errors.New("workloadfed: destination URL or resolved IP is forbidden by SSRF policy")

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	prefixBenchmark  = netip.MustParsePrefix("198.18.0.0/15")
	prefixDocV4A     = netip.MustParsePrefix("192.0.2.0/24")
	prefixDocV4B     = netip.MustParsePrefix("198.51.100.0/24")
	prefixDocV4C     = netip.MustParsePrefix("203.0.113.0/24")
	prefixBroadcast  = netip.MustParsePrefix("255.255.255.255/32")
	prefixDocV6      = netip.MustParsePrefix("2001:db8::/32")
	prefixDiscardV6  = netip.MustParsePrefix("100::/64")
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
)

// SafeIPAllowed reports whether ip is a globally routable unicast address
// permitted for outbound OIDC_JWKS synchronization.
func SafeIPAllowed(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return false
	}
	for _, blocked := range []netip.Prefix{
		prefixCGNAT,
		prefixThisNet,
		prefixBenchmark,
		prefixDocV4A,
		prefixDocV4B,
		prefixDocV4C,
		prefixBroadcast,
		prefixDocV6,
		prefixDiscardV6,
		prefixReservedV4,
	} {
		if blocked.Contains(ip) {
			return false
		}
	}
	return true
}

// NewSSRFHardenedHTTPClient constructs an HTTP client for OIDC_JWKS background
// polling: disables redirects, disables environment proxies, enforces TLS >= 1.2,
// and resolves DNS inside DialContext so every resolved IP is validated against
// SafeIPAllowed before connecting directly to the verified IP (blocking DNS rebinding).
func NewSSRFHardenedHTTPClient(timeout time.Duration, tlsCfg *tls.Config) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var clonedTLS *tls.Config
	if tlsCfg != nil {
		clonedTLS = tlsCfg.Clone()
	} else {
		clonedTLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if clonedTLS.MinVersion < tls.VersionTLS12 {
		clonedTLS.MinVersion = tls.VersionTLS12
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       clonedTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid dial address", ErrUnsafeDestination)
			}
			if ip, perr := netip.ParseAddr(host); perr == nil {
				if !SafeIPAllowed(ip) {
					return nil, fmt.Errorf("%w: literal IP address rejected", ErrUnsafeDestination)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("workloadfed: resolve OIDC host: %w", err)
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
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectForbidden
		},
	}
}

// OIDCPublishRequest passes parsed OIDC_JWKS keys to the repository CAS publisher.
type OIDCPublishRequest struct {
	ProviderID         string
	PolicyVersion      int64
	ExpectedGeneration int64
	Keys               []IssuerKey
	FreshnessWindow    time.Duration
	Actor              string
}

// OIDCSyncStore is the persistence port used by OIDCSyncer.
type OIDCSyncStore interface {
	ListActiveOIDCPolicies(ctx context.Context) ([]OIDCPolicyTarget, error)
	PublishOIDCKeyset(ctx context.Context, req OIDCPublishRequest) (KeysetSnapshot, bool, error)
	RefreshSnapshotFreshness(
		ctx context.Context,
		providerID string,
		policyVersion int64,
		expectedGeneration int64,
		freshnessWindow time.Duration,
		actor string,
	) (KeysetSnapshot, error)
}

// OIDCSyncConfig configures the background OIDC_JWKS synchronizer.
type OIDCSyncConfig struct {
	Store           OIDCSyncStore
	HTTPClient      *http.Client
	DialContext     func(ctx context.Context, network, addr string) (net.Conn, error)
	RequestTimeout  time.Duration
	FreshnessWindow time.Duration
	Actor           string
	Clock           func() time.Time
	Logger          *slog.Logger
}

// OIDCSyncOutcome reports the non-secret result of one policy synchronization tick.
type OIDCSyncOutcome struct {
	ProviderID    string
	PolicyVersion int64
	Generation    int64
	NotModified   bool
	Published     bool
	StaleAfter    *time.Time
	Err           error
}

// OIDCSyncStatus tracks the latest non-secret synchronization telemetry per policy.
type OIDCSyncStatus struct {
	LastAttemptAt  time.Time
	LastSuccessAt  time.Time
	LastGeneration int64
	LastETag       string
	LastError      string
}

type policyETagKey struct {
	accountID     string
	providerID    string
	policyVersion int64
	policyDigest  string
}

type originClientKey struct {
	accountID     string
	providerID    string
	policyVersion int64
	policyDigest  string
	origin        string
}

type cachedETag struct {
	generation int64
	etag       string
}

// OIDCSyncer synchronizes active OIDC_JWKS policies over pinned HTTPS channels
// with isolated per-(scope, trustVersion, origin) HTTP clients and caches,
// without ever performing outbound calls on the token exchange path.
type OIDCSyncer struct {
	store           OIDCSyncStore
	fallbackClient  *http.Client
	dialContext     func(ctx context.Context, network, addr string) (net.Conn, error)
	requestTimeout  time.Duration
	freshnessWindow time.Duration
	actor           string
	clock           func() time.Time
	logger          *slog.Logger

	mu      sync.RWMutex
	clients map[originClientKey]*http.Client
	etags   map[policyETagKey]cachedETag
	status  map[policyETagKey]OIDCSyncStatus
}

// NewOIDCSyncer constructs an SSRF-hardened OIDC_JWKS background synchronizer.
func NewOIDCSyncer(cfg OIDCSyncConfig) (*OIDCSyncer, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: OIDC sync store is required", ErrInvalidArgument)
	}
	var fallback *http.Client
	if cfg.HTTPClient != nil {
		// Legacy/test fallback client used only when no explicit TransportTrust
		// origin policy requires a dedicated per-origin TLS pool. Always enforce
		// redirect refusal.
		cloned := *cfg.HTTPClient
		cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
			return ErrRedirectForbidden
		}
		fallback = &cloned
	}
	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = 10 * time.Second
	}
	window := cfg.FreshnessWindow
	if window <= 0 {
		window = DefaultSnapshotFreshness
	}
	actor := strings.TrimSpace(cfg.Actor)
	if actor == "" {
		actor = "system:oidc_jwks_sync"
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &OIDCSyncer{
		store:           cfg.Store,
		fallbackClient:  fallback,
		dialContext:     cfg.DialContext,
		requestTimeout:  reqTimeout,
		freshnessWindow: window,
		actor:           actor,
		clock:           clock,
		logger:          logger,
		clients:         make(map[originClientKey]*http.Client),
		etags:           make(map[policyETagKey]cachedETag),
		status:          make(map[policyETagKey]OIDCSyncStatus),
	}, nil
}

// SyncOnce polls every currently active OIDC_JWKS policy once.
func (s *OIDCSyncer) SyncOnce(ctx context.Context) ([]OIDCSyncOutcome, error) {
	targets, err := s.store.ListActiveOIDCPolicies(ctx)
	if err != nil {
		return nil, err
	}
	outcomes := make([]OIDCSyncOutcome, 0, len(targets))
	for _, target := range targets {
		outcomes = append(outcomes, s.SyncPolicy(ctx, target))
	}
	return outcomes, nil
}

// Status returns the last recorded non-secret synchronization state for a policy.
func (s *OIDCSyncer) Status(providerID string, policyVersion int64) (OIDCSyncStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k, st := range s.status {
		if k.providerID == providerID && k.policyVersion == policyVersion {
			return st, true
		}
	}
	return OIDCSyncStatus{}, false
}

// EvictScope closes and removes cached HTTP clients and ETag entries for a
// provider or policy version when trust changes or the provider is disabled.
func (s *OIDCSyncer) EvictScope(accountID, providerID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, cl := range s.clients {
		if k.accountID == accountID && k.providerID == providerID {
			if tr, ok := cl.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			delete(s.clients, k)
		}
	}
	for k := range s.etags {
		if k.accountID == accountID && k.providerID == providerID {
			delete(s.etags, k)
		}
	}
}

func (s *OIDCSyncer) clientForOrigin(target OIDCPolicyTarget, originPolicy TransportTrustOrigin) (*http.Client, error) {
	// If a unit test supplied a custom HTTPClient AND the origin uses SYSTEM mode
	// without custom CA certs and without an explicit DialContext, reuse the
	// cloned test client so existing unit tests stay compatible.
	if s.fallbackClient != nil && originPolicy.Mode == TransportTrustSystem && s.dialContext == nil && len(target.TransportTrust.Origins) == 0 {
		return s.fallbackClient, nil
	}
	ck := originClientKey{
		accountID:     target.AccountID,
		providerID:    target.ProviderID,
		policyVersion: target.PolicyVersion,
		policyDigest:  target.PolicyDigest,
		origin:        originPolicy.Origin,
	}
	s.mu.RLock()
	if existing, ok := s.clients[ck]; ok {
		s.mu.RUnlock()
		return existing, nil
	}
	s.mu.RUnlock()

	cl, err := BuildOriginHTTPClient(originPolicy, s.requestTimeout, s.dialContext)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if existing, ok := s.clients[ck]; ok {
		s.mu.Unlock()
		if tr, ok := cl.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		return existing, nil
	}
	s.clients[ck] = cl
	s.mu.Unlock()
	return cl, nil
}

// SyncPolicy synchronizes one OIDC_JWKS policy target. On any error, the prior
// snapshot and its stale_after deadline are preserved untouched.
func (s *OIDCSyncer) SyncPolicy(ctx context.Context, target OIDCPolicyTarget) OIDCSyncOutcome {
	now := s.clock().UTC()
	key := policyETagKey{
		accountID:     target.AccountID,
		providerID:    target.ProviderID,
		policyVersion: target.PolicyVersion,
		policyDigest:  target.PolicyDigest,
	}
	out := OIDCSyncOutcome{
		ProviderID:    target.ProviderID,
		PolicyVersion: target.PolicyVersion,
		Generation:    target.ActiveGeneration,
		StaleAfter:    target.StaleAfter,
	}

	fail := func(err error) OIDCSyncOutcome {
		out.Err = err
		s.mu.Lock()
		st := s.status[key]
		st.LastAttemptAt = now
		st.LastError = err.Error()
		s.status[key] = st
		s.mu.Unlock()
		return out
	}

	discoveryURL, allowedHosts, err := extractPinnedOIDCConfig(target)
	if err != nil {
		return fail(err)
	}

	effectiveTrust := target.TransportTrust
	if len(effectiveTrust.Origins) == 0 {
		effectiveTrust, err = NormalizeTransportTrust(TransportTrust{}, discoveryURL.String(), true)
		if err != nil {
			return fail(err)
		}
	}

	discOrigin, err := effectiveTrust.OriginPolicy(discoveryURL.String())
	if err != nil {
		return fail(fmt.Errorf("oidc discovery transport trust: %w", err))
	}
	discClient, err := s.clientForOrigin(target, discOrigin)
	if err != nil {
		return fail(fmt.Errorf("oidc discovery client: %w", err))
	}

	// Step 1: fetch and strictly verify OIDC discovery document.
	discBody, _, statusCode, err := fetchBoundedWithClient(ctx, discClient, discoveryURL.String(), "")
	if err != nil {
		return fail(fmt.Errorf("oidc discovery fetch: %w", err))
	}
	if statusCode != http.StatusOK {
		return fail(fmt.Errorf("oidc discovery returned HTTP %d", statusCode))
	}
	discObj, dup, err := decodeStrictJSONObject(discBody, MaxJSONDepth)
	if err != nil {
		if dup {
			return fail(fmt.Errorf("%w: duplicate JSON key in discovery document", ErrInvalidArgument))
		}
		return fail(fmt.Errorf("%w: invalid discovery JSON: %v", ErrInvalidArgument, err))
	}
	docIssuer, _ := discObj["issuer"].(string)
	if docIssuer != target.Issuer {
		return fail(fmt.Errorf("%w: discovery issuer mismatch", ErrUnsafeDestination))
	}
	jwksURI, _ := discObj["jwks_uri"].(string)
	parsedJWKS, err := validatePinnedHTTPSURL(jwksURI)
	if err != nil {
		return fail(fmt.Errorf("invalid discovery jwks_uri: %w", err))
	}
	if len(target.TransportTrust.Origins) > 0 {
		allowedHosts = nil
	}
	jwksOrigin, err := oidcJWKSOrigin(effectiveTrust, parsedJWKS, allowedHosts)
	if err != nil {
		return fail(fmt.Errorf("oidc jwks transport trust: %w", err))
	}
	jwksClient, err := s.clientForOrigin(target, jwksOrigin)
	if err != nil {
		return fail(fmt.Errorf("oidc jwks client: %w", err))
	}

	// Step 2: fetch JWKS using conditional ETag when confirming the active generation.
	var ifNoneMatch string
	if target.ActiveGeneration > 0 {
		s.mu.RLock()
		if cached, ok := s.etags[key]; ok && cached.generation == target.ActiveGeneration {
			ifNoneMatch = cached.etag
		}
		s.mu.RUnlock()
	}

	jwksBody, respETag, jwksStatus, err := fetchBoundedWithClient(ctx, jwksClient, parsedJWKS.String(), ifNoneMatch)
	if err != nil {
		return fail(fmt.Errorf("oidc jwks fetch: %w", err))
	}

	var snap KeysetSnapshot
	switch jwksStatus {
	case http.StatusNotModified:
		if target.ActiveGeneration < 1 || ifNoneMatch == "" {
			return fail(fmt.Errorf("%w: unexpected HTTP 304 without active generation", ErrInvalidArgument))
		}
		snap, err = s.store.RefreshSnapshotFreshness(
			ctx, target.ProviderID, target.PolicyVersion, target.ActiveGeneration, s.freshnessWindow, s.actor,
		)
		if err != nil {
			return fail(err)
		}
		out.NotModified = true
	case http.StatusOK:
		keys, perr := ParseJWKSet(jwksBody, target.AllowedAlgs)
		if perr != nil {
			return fail(perr)
		}
		checksum, cerr := ComputeSnapshotChecksum(keys)
		if cerr != nil {
			return fail(cerr)
		}
		if target.ActiveGeneration > 0 && target.ChecksumSHA256 != "" && checksum == target.ChecksumSHA256 {
			snap, err = s.store.RefreshSnapshotFreshness(
				ctx, target.ProviderID, target.PolicyVersion, target.ActiveGeneration, s.freshnessWindow, s.actor,
			)
			if err != nil {
				return fail(err)
			}
			out.NotModified = true
		} else {
			var replay bool
			snap, replay, err = s.store.PublishOIDCKeyset(ctx, OIDCPublishRequest{
				ProviderID:         target.ProviderID,
				PolicyVersion:      target.PolicyVersion,
				ExpectedGeneration: target.ActiveGeneration,
				Keys:               keys,
				FreshnessWindow:    s.freshnessWindow,
				Actor:              s.actor,
			})
			if err != nil {
				return fail(err)
			}
			out.Published = !replay
		}
	default:
		return fail(fmt.Errorf("oidc jwks returned HTTP %d", jwksStatus))
	}

	out.Generation = snap.Generation
	out.StaleAfter = snap.StaleAfter

	s.mu.Lock()
	if respETag != "" {
		s.etags[key] = cachedETag{generation: snap.Generation, etag: respETag}
	} else if out.Published {
		delete(s.etags, key)
	}
	st := s.status[key]
	st.LastAttemptAt = now
	st.LastSuccessAt = now
	st.LastGeneration = snap.Generation
	if respETag != "" {
		st.LastETag = respETag
	}
	st.LastError = ""
	s.status[key] = st
	s.mu.Unlock()
	return out
}

// ProbeOIDCEndpoint performs an isolated diagnostic probe for IdentityProvider.Test,
// separating TLS verification, discovery metadata validation, and JWKS key parsing
// without mutating snapshots or creating sessions (kaname#1185, ADR-0008).
func ProbeOIDCEndpoint(
	ctx context.Context,
	issuer, discoveryURL string,
	allowedAlgs []string,
	trust TransportTrust,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) (tlsOut, metaOut, keysOut CheckOutcome) {
	return probeOIDCEndpoint(ctx, issuer, discoveryURL, allowedAlgs, trust, nil, dialContext)
}

func ProbeWorkloadOIDCEndpoint(
	ctx context.Context,
	issuer string,
	sourceConfig map[string]any,
	allowedAlgs []string,
	trust TransportTrust,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) (tlsOut, metaOut, keysOut CheckOutcome) {
	discoveryURL, _ := sourceConfig["discovery_url"].(string)
	var legacyHosts map[string]bool
	if len(trust.Origins) == 0 {
		_, legacyHosts, _ = extractPinnedOIDCConfig(OIDCPolicyTarget{SourceConfig: sourceConfig})
	}
	return probeOIDCEndpoint(ctx, issuer, discoveryURL, allowedAlgs, trust, legacyHosts, dialContext)
}

func probeOIDCEndpoint(
	ctx context.Context,
	issuer, discoveryURL string,
	allowedAlgs []string,
	trust TransportTrust,
	legacyHosts map[string]bool,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) (tlsOut, metaOut, keysOut CheckOutcome) {
	if strings.TrimSpace(discoveryURL) == "" {
		discoveryURL = strings.TrimRight(strings.TrimSpace(issuer), "/") + "/.well-known/openid-configuration"
	}
	discURL, err := validatePinnedHTTPSURL(discoveryURL)
	if err != nil {
		tlsOut = CheckOutcome{Status: "FAILED", Code: "INVALID_DISCOVERY_URL", Message: err.Error()}
		metaOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	effectiveTrust := trust
	if len(effectiveTrust.Origins) == 0 {
		effectiveTrust, err = NormalizeTransportTrust(TransportTrust{}, discURL.String(), true)
		if err != nil {
			tlsOut = CheckOutcome{Status: "FAILED", Code: "INVALID_TRANSPORT_TRUST", Message: err.Error()}
			metaOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
			keysOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
			return tlsOut, metaOut, keysOut
		}
	}
	discOrigin, err := effectiveTrust.OriginPolicy(discURL.String())
	if err != nil {
		tlsOut = CheckOutcome{Status: "FAILED", Code: "ORIGIN_NOT_APPROVED", Message: err.Error()}
		metaOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	discClient, err := BuildOriginHTTPClient(discOrigin, 10*time.Second, dialContext)
	if err != nil {
		tlsOut = CheckOutcome{Status: "FAILED", Code: "TLS_CONFIG_ERROR", Message: err.Error(), Origin: discOrigin.Origin}
		metaOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	if tr, ok := discClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	discBody, _, statusCode, err := fetchBoundedWithClient(ctx, discClient, discURL.String(), "")
	if err != nil {
		tlsOut = CheckOutcome{
			Status:                      "FAILED",
			Code:                        "TLS_OR_NETWORK_ERROR",
			Message:                     err.Error(),
			Origin:                      discOrigin.Origin,
			VerifiedCAThumbprintsSHA256: discOrigin.CACertificateThumbprintsSHA256,
		}
		metaOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "TLS_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	tlsOut = CheckOutcome{
		Status:                      "PASSED",
		Code:                        "TLS_VERIFIED",
		Origin:                      discOrigin.Origin,
		VerifiedCAThumbprintsSHA256: discOrigin.CACertificateThumbprintsSHA256,
	}
	if statusCode != http.StatusOK {
		metaOut = CheckOutcome{Status: "FAILED", Code: "DISCOVERY_HTTP_ERROR", Message: fmt.Sprintf("HTTP %d", statusCode), Origin: discOrigin.Origin}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "METADATA_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	discObj, dup, err := decodeStrictJSONObject(discBody, MaxJSONDepth)
	if err != nil || dup {
		metaOut = CheckOutcome{Status: "FAILED", Code: "DISCOVERY_JSON_INVALID", Message: fmt.Sprintf("invalid discovery JSON: %v", err), Origin: discOrigin.Origin}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "METADATA_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	docIssuer, _ := discObj["issuer"].(string)
	if docIssuer != issuer {
		metaOut = CheckOutcome{Status: "FAILED", Code: "ISSUER_MISMATCH", Message: "discovery issuer does not match registered issuer", Origin: discOrigin.Origin}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "METADATA_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	jwksURI, _ := discObj["jwks_uri"].(string)
	parsedJWKS, err := validatePinnedHTTPSURL(jwksURI)
	if err != nil {
		metaOut = CheckOutcome{Status: "FAILED", Code: "INVALID_JWKS_URI", Message: err.Error(), Origin: discOrigin.Origin}
		keysOut = CheckOutcome{Status: "SKIPPED", Code: "METADATA_FAILED"}
		return tlsOut, metaOut, keysOut
	}
	metaOut = CheckOutcome{Status: "PASSED", Code: "METADATA_VERIFIED", Origin: discOrigin.Origin}

	jwksOrigin, err := oidcJWKSOrigin(effectiveTrust, parsedJWKS, legacyHosts)
	if err != nil {
		keysOut = CheckOutcome{Status: "FAILED", Code: "JWKS_ORIGIN_NOT_APPROVED", Message: err.Error()}
		return tlsOut, metaOut, keysOut
	}
	jwksClient, err := BuildOriginHTTPClient(jwksOrigin, 10*time.Second, dialContext)
	if err != nil {
		keysOut = CheckOutcome{Status: "FAILED", Code: "JWKS_TLS_CONFIG_ERROR", Message: err.Error(), Origin: jwksOrigin.Origin}
		return tlsOut, metaOut, keysOut
	}
	if tr, ok := jwksClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	jwksBody, _, jwksStatus, err := fetchBoundedWithClient(ctx, jwksClient, parsedJWKS.String(), "")
	if err != nil {
		keysOut = CheckOutcome{Status: "FAILED", Code: "JWKS_FETCH_ERROR", Message: err.Error(), Origin: jwksOrigin.Origin}
		return tlsOut, metaOut, keysOut
	}
	if jwksStatus != http.StatusOK {
		keysOut = CheckOutcome{Status: "FAILED", Code: "JWKS_HTTP_ERROR", Message: fmt.Sprintf("HTTP %d", jwksStatus), Origin: jwksOrigin.Origin}
		return tlsOut, metaOut, keysOut
	}
	algs := allowedAlgs
	if len(algs) == 0 {
		algs = []string{"RS256", "ES256", "EdDSA"}
	}
	keys, err := ParseJWKSet(jwksBody, algs)
	if err != nil {
		keysOut = CheckOutcome{Status: "FAILED", Code: "JWKS_PARSE_ERROR", Message: err.Error(), Origin: jwksOrigin.Origin}
		return tlsOut, metaOut, keysOut
	}
	keysOut = CheckOutcome{
		Status:                      "PASSED",
		Code:                        "KEYS_VERIFIED",
		Origin:                      jwksOrigin.Origin,
		VerifiedCAThumbprintsSHA256: jwksOrigin.CACertificateThumbprintsSHA256,
		KeyCount:                    len(keys),
	}
	return tlsOut, metaOut, keysOut
}

func oidcJWKSOrigin(trust TransportTrust, jwks *url.URL, legacyHosts map[string]bool) (TransportTrustOrigin, error) {
	if legacyHosts != nil && !legacyHosts[strings.ToLower(jwks.Hostname())] {
		return TransportTrustOrigin{}, fmt.Errorf("%w: jwks_uri host is outside pinned host allowlist", ErrUnsafeDestination)
	}
	origin, err := trust.OriginPolicy(jwks.String())
	if err == nil || legacyHosts == nil {
		return origin, err
	}
	// Legacy OIDC policies pinned hosts in source_config before typed origins.
	canonical, err := OriginOfURL(jwks.String())
	return TransportTrustOrigin{Origin: canonical, Mode: TransportTrustSystem}, err
}

func fetchBoundedWithClient(ctx context.Context, client *http.Client, rawURL, ifNoneMatch string) ([]byte, string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := client.Do(req) // #nosec G704 -- URL проверен validatePinnedHTTPSURL и transportTrust.OriginPolicy, транспорт без редиректов с проверкой SafeIPAllowed
	if err != nil {
		return nil, "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
		return nil, "", resp.StatusCode, ErrRedirectForbidden
	}
	if resp.StatusCode == http.StatusNotModified {
		return nil, strings.TrimSpace(resp.Header.Get("ETag")), resp.StatusCode, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxKeysetPayloadBytes+1))
	if err != nil {
		return nil, "", resp.StatusCode, err
	}
	if len(body) > MaxKeysetPayloadBytes {
		return nil, "", resp.StatusCode, fmt.Errorf("%w: response body exceeds %d bytes", ErrInvalidArgument, MaxKeysetPayloadBytes)
	}
	return body, strings.TrimSpace(resp.Header.Get("ETag")), resp.StatusCode, nil
}

func extractPinnedOIDCConfig(target OIDCPolicyTarget) (*url.URL, map[string]bool, error) {
	rawDisc, _ := target.SourceConfig["discovery_url"].(string)
	if strings.TrimSpace(rawDisc) == "" {
		return nil, nil, fmt.Errorf("%w: OIDC_JWKS source_config.discovery_url is required", ErrInvalidArgument)
	}
	discURL, err := validatePinnedHTTPSURL(rawDisc)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid discovery_url: %w", err)
	}
	allowed := map[string]bool{
		strings.ToLower(discURL.Hostname()): true,
	}
	if rawHost, ok := target.SourceConfig["allowed_jwks_host"].(string); ok && strings.TrimSpace(rawHost) != "" {
		allowed[strings.ToLower(strings.TrimSpace(rawHost))] = true
	}
	if rawHosts, ok := target.SourceConfig["allowed_jwks_hosts"].([]any); ok {
		for _, h := range rawHosts {
			if hs, ok := h.(string); ok && strings.TrimSpace(hs) != "" {
				allowed[strings.ToLower(strings.TrimSpace(hs))] = true
			}
		}
	}
	return discURL, allowed, nil
}

func validatePinnedHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrUnsafeDestination)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("%w: URL must be https without userinfo", ErrUnsafeDestination)
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !SafeIPAllowed(ip) {
		return nil, fmt.Errorf("%w: literal IP destination rejected", ErrUnsafeDestination)
	}
	return u, nil
}
