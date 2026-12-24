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
	providerID    string
	policyVersion int64
}

type cachedETag struct {
	generation int64
	etag       string
}

// OIDCSyncer synchronizes active OIDC_JWKS policies over pinned HTTPS channels
// without ever blocking or performing outbound calls on the token exchange path.
type OIDCSyncer struct {
	store           OIDCSyncStore
	client          *http.Client
	freshnessWindow time.Duration
	actor           string
	clock           func() time.Time
	logger          *slog.Logger

	mu     sync.RWMutex
	etags  map[policyETagKey]cachedETag
	status map[policyETagKey]OIDCSyncStatus
}

// NewOIDCSyncer constructs an SSRF-hardened OIDC_JWKS background synchronizer.
func NewOIDCSyncer(cfg OIDCSyncConfig) (*OIDCSyncer, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: OIDC sync store is required", ErrInvalidArgument)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = NewSSRFHardenedHTTPClient(10*time.Second, nil)
	} else {
		// Always enforce redirect refusal even when a custom client is supplied.
		cloned := *client
		cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
			return ErrRedirectForbidden
		}
		client = &cloned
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
		client:          client,
		freshnessWindow: window,
		actor:           actor,
		clock:           clock,
		logger:          logger,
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
	st, ok := s.status[policyETagKey{providerID: providerID, policyVersion: policyVersion}]
	return st, ok
}

// SyncPolicy synchronizes one OIDC_JWKS policy target. On any error, the prior
// snapshot and its stale_after deadline are preserved untouched.
func (s *OIDCSyncer) SyncPolicy(ctx context.Context, target OIDCPolicyTarget) OIDCSyncOutcome {
	now := s.clock().UTC()
	key := policyETagKey{providerID: target.ProviderID, policyVersion: target.PolicyVersion}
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

	// Step 1: fetch and strictly verify OIDC discovery document.
	discBody, _, statusCode, err := s.fetchBounded(ctx, discoveryURL.String(), "")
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
	if !allowedHosts[strings.ToLower(parsedJWKS.Hostname())] {
		return fail(fmt.Errorf("%w: jwks_uri host is outside pinned host allowlist", ErrUnsafeDestination))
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

	jwksBody, respETag, jwksStatus, err := s.fetchBounded(ctx, parsedJWKS.String(), ifNoneMatch)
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

func (s *OIDCSyncer) fetchBounded(ctx context.Context, rawURL, ifNoneMatch string) ([]byte, string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := s.client.Do(req) // #nosec G704 -- URL проверен validateSafeHTTPSURL, транспорт использует SafeDialContext без редиректов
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
