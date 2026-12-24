// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	managedPushPublishPath = "/internal/workload-federation/keysets/publish"
	managedPushStatusPath  = "/internal/workload-federation/keysets/status"
)

// ManagedPushClientConfig configures the mTLS MANAGED_PUSH keyset publisher
// client used by Kubernetes and Iori cluster controllers (kaname#1189, ADR-0005).
type ManagedPushClientConfig struct {
	// KanameBaseURL is the HTTPS base URL of Kaname's cluster-internal mTLS listener.
	KanameBaseURL string
	// KanameHTTPClient is the mTLS-configured HTTP client used to call Kaname.
	// Redirects are always disabled and Authorization headers are never sent.
	KanameHTTPClient *http.Client
	// ClusterHTTPClient is the cluster-CA-pinned HTTP client used to read the
	// cluster OIDC discovery and JWKS endpoints. Redirects are always disabled.
	ClusterHTTPClient *http.Client
	Logger            *slog.Logger
}

// ManagedPushTarget describes one (account, cluster, provider, policy_version)
// managed keyset publication loop target.
type ManagedPushTarget struct {
	AccountID        string
	ClusterID        string
	ProviderID       string
	PolicyVersion    int64
	SourceRef        string
	ExpectedIssuer   string
	DiscoveryURL     string
	AllowedJWKSHosts []string
	AllowedAlgs      []string
}

// ManagedPushStatus represents Kaname's response to GET /keysets/status.
type ManagedPushStatus struct {
	ProviderID       string
	AccountID        string
	PolicyVersion    int64
	State            IssuerState
	TrustMode        TrustMode
	ActiveGeneration int64
	ChecksumSHA256   string
	KeyCount         int
	ConfirmedAt      *time.Time
	StaleAfter       *time.Time
}

// ManagedPushResult reports the non-secret outcome of one SyncOnce pass.
type ManagedPushResult struct {
	ProviderID       string
	PolicyVersion    int64
	Generation       int64
	ChecksumSHA256   string
	KeyCount         int
	IdempotentReplay bool
	ConfirmedAt      time.Time
	StaleAfter       *time.Time
}

// ManagedPushClient reads cluster OIDC discovery/JWKS over a pinned cluster TLS
// client and publishes normalized keyset snapshots to Kaname over mTLS using
// optimistic CAS on expected_generation.
type ManagedPushClient struct {
	kanameBaseURL *url.URL
	kanameClient  *http.Client
	clusterClient *http.Client
	logger        *slog.Logger
}

// NewManagedPushClient constructs a hardened MANAGED_PUSH publisher client.
func NewManagedPushClient(cfg ManagedPushClientConfig) (*ManagedPushClient, error) {
	baseURL, err := validateHTTPSURLNoUserinfo(cfg.KanameBaseURL)
	if err != nil {
		return nil, fmt.Errorf("workloadfed: invalid KanameBaseURL: %w", err)
	}
	baseURL.Path = strings.TrimRight(baseURL.Path, "/")

	kanameClient := cloneNoRedirectHTTPClient(cfg.KanameHTTPClient)
	clusterClient := cloneNoRedirectHTTPClient(cfg.ClusterHTTPClient)
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &ManagedPushClient{
		kanameBaseURL: baseURL,
		kanameClient:  kanameClient,
		clusterClient: clusterClient,
		logger:        logger,
	}, nil
}

// FetchClusterKeys fetches and strictly validates the cluster's OIDC discovery
// document and JWKS over the cluster TLS client without following redirects.
func (c *ManagedPushClient) FetchClusterKeys(
	ctx context.Context,
	expectedIssuer, discoveryURL string,
	allowedJWKSHosts, allowedAlgs []string,
) ([]IssuerKey, error) {
	expectedIssuer = strings.TrimSpace(expectedIssuer)
	if expectedIssuer == "" {
		return nil, fmt.Errorf("%w: expectedIssuer is required", ErrInvalidArgument)
	}
	discURL, err := validateHTTPSURLNoUserinfo(discoveryURL)
	if err != nil {
		return nil, fmt.Errorf("workloadfed: invalid cluster discovery URL: %w", err)
	}

	discBody, status, err := fetchBoundedJSON(ctx, c.clusterClient, discURL.String())
	if err != nil {
		return nil, fmt.Errorf("workloadfed: cluster discovery fetch: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("workloadfed: cluster discovery returned HTTP %d", status)
	}
	discObj, dup, err := decodeStrictJSONObject(discBody, MaxJSONDepth)
	if err != nil {
		if dup {
			return nil, fmt.Errorf("%w: duplicate JSON key in cluster discovery", ErrInvalidArgument)
		}
		return nil, fmt.Errorf("%w: malformed cluster discovery JSON: %v", ErrInvalidArgument, err)
	}
	docIssuer, _ := discObj["issuer"].(string)
	if docIssuer != expectedIssuer {
		return nil, fmt.Errorf("%w: cluster discovery issuer mismatch", ErrUnsafeDestination)
	}
	rawJWKS, _ := discObj["jwks_uri"].(string)
	jwksURL, err := validateHTTPSURLNoUserinfo(rawJWKS)
	if err != nil {
		return nil, fmt.Errorf("workloadfed: invalid cluster jwks_uri: %w", err)
	}

	allowedHosts := map[string]bool{
		strings.ToLower(discURL.Hostname()): true,
	}
	for _, h := range allowedJWKSHosts {
		if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
			allowedHosts[trimmed] = true
		}
	}
	if !allowedHosts[strings.ToLower(jwksURL.Hostname())] {
		return nil, fmt.Errorf("%w: cluster jwks_uri host outside allowed hosts", ErrUnsafeDestination)
	}

	jwksBody, jwksStatus, err := fetchBoundedJSON(ctx, c.clusterClient, jwksURL.String())
	if err != nil {
		return nil, fmt.Errorf("workloadfed: cluster jwks fetch: %w", err)
	}
	if jwksStatus != http.StatusOK {
		return nil, fmt.Errorf("workloadfed: cluster jwks returned HTTP %d", jwksStatus)
	}
	return ParseJWKSet(jwksBody, allowedAlgs)
}

// GetStatus queries Kaname's current confirmed generation and freshness status
// for (providerID, policyVersion) over mTLS (without an Authorization header).
func (c *ManagedPushClient) GetStatus(
	ctx context.Context,
	providerID string,
	policyVersion int64,
) (ManagedPushStatus, error) {
	providerID = strings.TrimSpace(providerID)
	if providerID == "" || policyVersion < 1 {
		return ManagedPushStatus{}, fmt.Errorf("%w: providerID and positive policyVersion are required", ErrInvalidArgument)
	}
	u := *c.kanameBaseURL
	u.Path = c.kanameBaseURL.Path + managedPushStatusPath
	q := u.Query()
	q.Set("provider_id", providerID)
	q.Set("policy_version", strconv.FormatInt(policyVersion, 10))
	u.RawQuery = q.Encode()

	body, status, err := fetchBoundedJSON(ctx, c.kanameClient, u.String())
	if err != nil {
		return ManagedPushStatus{}, fmt.Errorf("workloadfed: kaname status request: %w", err)
	}
	if status != http.StatusOK {
		return ManagedPushStatus{}, mapManagedPushHTTPError(status, body)
	}
	var wire struct {
		ProviderID       string `json:"provider_id"`
		AccountID        string `json:"account_id"`
		PolicyVersion    int64  `json:"policy_version"`
		State            string `json:"state"`
		TrustMode        string `json:"trust_mode"`
		ActiveGeneration int64  `json:"active_generation"`
		ChecksumSHA256   string `json:"checksum_sha256"`
		KeyCount         int    `json:"key_count"`
		ConfirmedAt      string `json:"confirmed_at"`
		StaleAfter       string `json:"stale_after"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return ManagedPushStatus{}, fmt.Errorf("workloadfed: decode kaname status response: %w", err)
	}
	out := ManagedPushStatus{
		ProviderID:       wire.ProviderID,
		AccountID:        wire.AccountID,
		PolicyVersion:    wire.PolicyVersion,
		State:            IssuerState(wire.State),
		TrustMode:        TrustMode(wire.TrustMode),
		ActiveGeneration: wire.ActiveGeneration,
		ChecksumSHA256:   wire.ChecksumSHA256,
		KeyCount:         wire.KeyCount,
	}
	if wire.ConfirmedAt != "" {
		if ts, err := time.Parse(time.RFC3339Nano, wire.ConfirmedAt); err == nil {
			out.ConfirmedAt = &ts
		}
	}
	if wire.StaleAfter != "" {
		if ts, err := time.Parse(time.RFC3339Nano, wire.StaleAfter); err == nil {
			out.StaleAfter = &ts
		}
	}
	return out, nil
}

// SyncOnce fetches the cluster's current public signing keys, inspects Kaname's
// current active_generation, and publishes the normalized keyset via CAS.
// On a single 409 generation_conflict, SyncOnce re-reads status and retries once.
func (c *ManagedPushClient) SyncOnce(ctx context.Context, target ManagedPushTarget) (ManagedPushResult, error) {
	if strings.TrimSpace(target.AccountID) == "" ||
		strings.TrimSpace(target.ProviderID) == "" ||
		target.PolicyVersion < 1 ||
		strings.TrimSpace(target.SourceRef) == "" {
		return ManagedPushResult{}, fmt.Errorf("%w: account_id, provider_id, policy_version, and source_ref are required", ErrInvalidArgument)
	}

	keys, err := c.FetchClusterKeys(
		ctx,
		target.ExpectedIssuer,
		target.DiscoveryURL,
		target.AllowedJWKSHosts,
		target.AllowedAlgs,
	)
	if err != nil {
		return ManagedPushResult{}, err
	}

	const maxAttempts = 2
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		st, err := c.GetStatus(ctx, target.ProviderID, target.PolicyVersion)
		if err != nil {
			return ManagedPushResult{}, err
		}
		res, err := c.publishKeys(ctx, target, st.ActiveGeneration, keys)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !errors.Is(err, ErrGenerationConflict) {
			return ManagedPushResult{}, err
		}
		c.logger.Info("managed push generation conflict; refreshing status and retrying once",
			slog.String("provider_id", target.ProviderID),
			slog.Int64("policy_version", target.PolicyVersion),
			slog.Int64("stale_generation", st.ActiveGeneration))
	}
	return ManagedPushResult{}, lastErr
}

type managedPushKeyWire struct {
	KID          string     `json:"kid"`
	Algorithm    string     `json:"algorithm"`
	PublicKeyPEM string     `json:"public_key_pem"`
	NotBefore    *time.Time `json:"not_before,omitempty"`
	NotAfter     *time.Time `json:"not_after,omitempty"`
}

type managedPushPublishWire struct {
	AccountID          string               `json:"account_id"`
	ClusterID          string               `json:"cluster_id,omitempty"`
	ProviderID         string               `json:"provider_id"`
	PolicyVersion      int64                `json:"policy_version"`
	SourceRef          string               `json:"source_ref"`
	ExpectedGeneration int64                `json:"expected_generation"`
	Keys               []managedPushKeyWire `json:"keys"`
}

func (c *ManagedPushClient) publishKeys(
	ctx context.Context,
	target ManagedPushTarget,
	expectedGen int64,
	keys []IssuerKey,
) (ManagedPushResult, error) {
	items := make([]managedPushKeyWire, 0, len(keys))
	for _, k := range keys {
		items = append(items, managedPushKeyWire{
			KID:          k.KID,
			Algorithm:    k.Algorithm,
			PublicKeyPEM: k.PublicKeyPEM,
			NotBefore:    k.NotBefore,
			NotAfter:     k.NotAfter,
		})
	}
	payload, err := json.Marshal(managedPushPublishWire{
		AccountID:          target.AccountID,
		ClusterID:          target.ClusterID,
		ProviderID:         target.ProviderID,
		PolicyVersion:      target.PolicyVersion,
		SourceRef:          target.SourceRef,
		ExpectedGeneration: expectedGen,
		Keys:               items,
	})
	if err != nil {
		return ManagedPushResult{}, fmt.Errorf("workloadfed: marshal publish request: %w", err)
	}

	u := *c.kanameBaseURL
	u.Path = c.kanameBaseURL.Path + managedPushPublishPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return ManagedPushResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.kanameClient.Do(req) // #nosec G704 -- URL проверен при сборке клиента и исполняется через транспорт без редиректов
	if err != nil {
		return ManagedPushResult{}, fmt.Errorf("workloadfed: publish keyset request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return ManagedPushResult{}, ErrRedirectForbidden
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxKeysetPayloadBytes+1))
	if err != nil {
		return ManagedPushResult{}, fmt.Errorf("workloadfed: read publish response: %w", err)
	}
	if len(body) > MaxKeysetPayloadBytes {
		return ManagedPushResult{}, fmt.Errorf("%w: publish response exceeds %d bytes", ErrInvalidArgument, MaxKeysetPayloadBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return ManagedPushResult{}, mapManagedPushHTTPError(resp.StatusCode, body)
	}

	var wire struct {
		ProviderID       string `json:"provider_id"`
		PolicyVersion    int64  `json:"policy_version"`
		Generation       int64  `json:"generation"`
		ChecksumSHA256   string `json:"checksum_sha256"`
		ConfirmedAt      string `json:"confirmed_at"`
		StaleAfter       string `json:"stale_after"`
		IdempotentReplay bool   `json:"idempotent_replay"`
		KeyCount         int    `json:"key_count"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return ManagedPushResult{}, fmt.Errorf("workloadfed: decode publish response: %w", err)
	}
	res := ManagedPushResult{
		ProviderID:       wire.ProviderID,
		PolicyVersion:    wire.PolicyVersion,
		Generation:       wire.Generation,
		ChecksumSHA256:   wire.ChecksumSHA256,
		KeyCount:         wire.KeyCount,
		IdempotentReplay: wire.IdempotentReplay,
	}
	if wire.ConfirmedAt != "" {
		if ts, err := time.Parse(time.RFC3339Nano, wire.ConfirmedAt); err == nil {
			res.ConfirmedAt = ts
		}
	}
	if wire.StaleAfter != "" {
		if ts, err := time.Parse(time.RFC3339Nano, wire.StaleAfter); err == nil {
			res.StaleAfter = &ts
		}
	}
	return res, nil
}

func fetchBoundedJSON(ctx context.Context, client *http.Client, rawURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req) // #nosec G704 -- URL проверен при конфигурации источника и исполняется через транспорт без редиректов
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, ErrRedirectForbidden
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxKeysetPayloadBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > MaxKeysetPayloadBytes {
		return nil, resp.StatusCode, fmt.Errorf("%w: response body exceeds %d bytes", ErrInvalidArgument, MaxKeysetPayloadBytes)
	}
	return body, resp.StatusCode, nil
}

func mapManagedPushHTTPError(status int, body []byte) error {
	var errResp struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &errResp)
	code := strings.TrimSpace(errResp.Error)
	switch code {
	case "generation_conflict":
		return fmt.Errorf("%w (HTTP %d)", ErrGenerationConflict, status)
	case "key_material_revoked":
		return fmt.Errorf("%w (HTTP %d)", ErrKeyMaterialRevoked, status)
	case "key_material_conflict":
		return fmt.Errorf("%w (HTTP %d)", ErrKeyMaterialConflict, status)
	case "provider_inactive":
		return fmt.Errorf("%w (HTTP %d)", ErrChainInactive, status)
	case "unknown_provider":
		return fmt.Errorf("%w (HTTP %d)", ErrUnknownProvider, status)
	case "invalid_request", "invalid_jwks", "generation_mismatch":
		return fmt.Errorf("%w: %s (HTTP %d)", ErrInvalidArgument, code, status)
	default:
		if code == "" {
			return fmt.Errorf("workloadfed: managed push HTTP %d", status)
		}
		return fmt.Errorf("workloadfed: managed push HTTP %d: %s", status, code)
	}
}

func validateHTTPSURLNoUserinfo(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrUnsafeDestination)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("%w: URL must be https without userinfo", ErrUnsafeDestination)
	}
	return u, nil
}

func cloneNoRedirectHTTPClient(in *http.Client) *http.Client {
	if in == nil {
		return &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy:                 nil,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
				ForceAttemptHTTP2:     true,
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 10 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return ErrRedirectForbidden
			},
		}
	}
	cloned := *in
	if cloned.Timeout <= 0 {
		cloned.Timeout = 10 * time.Second
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return ErrRedirectForbidden
	}
	return &cloned
}
