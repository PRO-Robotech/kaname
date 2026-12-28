// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package workloadkeysethttp serves the cluster-internal mTLS HTTP endpoints
// for R4 MANAGED_PUSH keyset publication, keyset status inspection, and the
// cursor-based federation invalidation feed (ADR-0004, kaname#1189, kaname#1191).
package workloadkeysethttp

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// Internal HTTP paths registered on Kaname's cluster-internal mTLS listener.
const (
	PublishPath       = "/internal/workload-federation/keysets/publish"
	StatusPath        = "/internal/workload-federation/keysets/status"
	InvalidationsPath = "/internal/workload-federation/invalidations"
)

// Store is the persistence port backing the MANAGED_PUSH and invalidation endpoints.
type Store interface {
	GetKeysetStatus(ctx context.Context, providerID string, policyVersion int64) (workloadfed.KeysetStatus, error)
	PublishKeysetSnapshotIdempotent(ctx context.Context, in kanamepg.PublishKeysetInput) (workloadfed.KeysetSnapshot, bool, error)
	ListInvalidationEventsAfter(ctx context.Context, afterSeq int64, limit int) ([]workloadfed.InvalidationEvent, error)
}

// Config configures the workload federation internal HTTP handler.
type Config struct {
	Store             Store
	RequireClientCert bool
	// AllowedReaderSANs optionally restricts GET /invalidations and operator
	// GET /status callers by verified TLS SAN URI, DNSName, or CN. When empty,
	// any CA-verified mTLS client certificate may read /invalidations.
	AllowedReaderSANs []string
	FreshnessWindow   time.Duration
	Logger            *slog.Logger
}

// Handler serves /keysets/publish, /keysets/status, and /invalidations.
type Handler struct {
	cfg    Config
	logger *slog.Logger
}

// NewHandler constructs a workload federation internal HTTP handler.
func NewHandler(cfg Config) *Handler {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.FreshnessWindow <= 0 {
		cfg.FreshnessWindow = workloadfed.DefaultSnapshotFreshness
	}
	return &Handler{cfg: cfg, logger: logger}
}

// Register mounts the three R4 internal routes onto mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc(PublishPath, h.HandlePublish)
	mux.HandleFunc(StatusPath, h.HandleStatus)
	mux.HandleFunc(InvalidationsPath, h.HandleInvalidations)
}

type publishKeyItem struct {
	KID          string     `json:"kid"`
	Algorithm    string     `json:"algorithm"`
	PublicKeyPEM string     `json:"public_key_pem"`
	NotBefore    *time.Time `json:"not_before,omitempty"`
	NotAfter     *time.Time `json:"not_after,omitempty"`
}

type publishRequest struct {
	AccountID          string           `json:"account_id"`
	ClusterID          string           `json:"cluster_id,omitempty"`
	ProviderID         string           `json:"provider_id"`
	PolicyVersion      int64            `json:"policy_version"`
	SourceRef          string           `json:"source_ref"`
	ExpectedGeneration int64            `json:"expected_generation"`
	Generation         int64            `json:"generation,omitempty"`
	JWKS               json.RawMessage  `json:"jwks,omitempty"`
	Keys               []publishKeyItem `json:"keys,omitempty"`
	SubjectToken       string           `json:"subject_token,omitempty"`
	GrantType          string           `json:"grant_type,omitempty"`
}

// HandlePublish accepts an mTLS-authenticated MANAGED_PUSH keyset publication.
func (h *Handler) HandlePublish(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authorization_header_forbidden"})
		return
	}
	callerIDs, ok := h.verifyClientCert(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "client_certificate_required"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	if httpbody.Cap(w, r, workloadfed.MaxKeysetPayloadBytes) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "payload_too_large"})
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var req publishRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if req.SubjectToken != "" || req.GrantType != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "subject_token_forbidden"})
		return
	}
	if strings.TrimSpace(req.AccountID) == "" ||
		strings.TrimSpace(req.ProviderID) == "" ||
		req.PolicyVersion < 1 ||
		strings.TrimSpace(req.SourceRef) == "" ||
		req.ExpectedGeneration < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if req.Generation != 0 && req.Generation != req.ExpectedGeneration+1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "generation_mismatch"})
		return
	}
	hasJWKS := len(req.JWKS) > 0 && string(req.JWKS) != "null"
	hasKeys := len(req.Keys) > 0
	if hasJWKS == hasKeys {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "provide_exactly_one_of_jwks_or_keys"})
		return
	}

	status, err := h.cfg.Store.GetKeysetStatus(r.Context(), req.ProviderID, req.PolicyVersion)
	if errors.Is(err, workloadfed.ErrUnknownProvider) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown_provider"})
		return
	}
	if err != nil {
		h.logger.Error("managed push policy lookup failed", slog.String("err", err.Error()))
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store_unavailable"})
		return
	}
	if status.AccountID != req.AccountID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "publisher_forbidden"})
		return
	}
	if status.TrustMode != workloadfed.TrustModeManagedPush {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "trust_mode_not_managed_push"})
		return
	}
	if status.IssuerState == workloadfed.IssuerStateDisabled || status.IssuerState == workloadfed.IssuerStateRetired {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "provider_inactive"})
		return
	}

	actor, allowed := authorizeManagedPublisher(status.SourceConfig, req.SourceRef, req.ClusterID, callerIDs, h.cfg.RequireClientCert)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "publisher_forbidden"})
		return
	}

	var keys []workloadfed.IssuerKey
	if hasJWKS {
		keys, err = workloadfed.ParseJWKSet(req.JWKS, status.AllowedAlgs)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_jwks"})
			return
		}
	} else {
		keys = make([]workloadfed.IssuerKey, 0, len(req.Keys))
		for _, item := range req.Keys {
			keys = append(keys, workloadfed.IssuerKey{
				KID:          item.KID,
				Algorithm:    item.Algorithm,
				PublicKeyPEM: item.PublicKeyPEM,
				NotBefore:    item.NotBefore,
				NotAfter:     item.NotAfter,
			})
		}
	}

	snap, replay, err := h.cfg.Store.PublishKeysetSnapshotIdempotent(r.Context(), kanamepg.PublishKeysetInput{
		ProviderID:         req.ProviderID,
		PolicyVersion:      req.PolicyVersion,
		ExpectedGeneration: req.ExpectedGeneration,
		Keys:               keys,
		FreshnessWindow:    h.cfg.FreshnessWindow,
		Actor:              actor,
	})
	if err != nil {
		switch {
		case errors.Is(err, workloadfed.ErrGenerationConflict):
			writeJSON(w, http.StatusConflict, map[string]any{"error": "generation_conflict"})
		case errors.Is(err, workloadfed.ErrKeyMaterialRevoked):
			writeJSON(w, http.StatusConflict, map[string]any{"error": "key_material_revoked"})
		case errors.Is(err, workloadfed.ErrKeyMaterialConflict):
			writeJSON(w, http.StatusConflict, map[string]any{"error": "key_material_conflict"})
		case errors.Is(err, workloadfed.ErrChainInactive):
			writeJSON(w, http.StatusConflict, map[string]any{"error": "provider_inactive"})
		case errors.Is(err, workloadfed.ErrInvalidArgument):
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		default:
			h.logger.Error("managed push publish failed", slog.String("err", err.Error()))
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store_unavailable"})
		}
		return
	}

	resp := map[string]any{
		"provider_id":       snap.ProviderID,
		"policy_version":    snap.PolicyVersion,
		"generation":        snap.Generation,
		"checksum_sha256":   snap.ChecksumSHA256,
		"confirmed_at":      snap.ConfirmedAt.UTC().Format(time.RFC3339Nano),
		"idempotent_replay": replay,
		"key_count":         len(snap.Keys),
	}
	if snap.StaleAfter != nil {
		resp["stale_after"] = snap.StaleAfter.UTC().Format(time.RFC3339Nano)
	}
	writeJSON(w, http.StatusOK, resp)
}

// HandleStatus returns the latest confirmed keyset generation and freshness
// status for a (provider_id, policy_version) pair.
func (h *Handler) HandleStatus(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authorization_header_forbidden"})
		return
	}
	callerIDs, ok := h.verifyClientCert(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "client_certificate_required"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	providerID := strings.TrimSpace(r.URL.Query().Get("provider_id"))
	verStr := strings.TrimSpace(r.URL.Query().Get("policy_version"))
	policyVersion, err := strconv.ParseInt(verStr, 10, 64)
	if providerID == "" || err != nil || policyVersion < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}

	status, err := h.cfg.Store.GetKeysetStatus(r.Context(), providerID, policyVersion)
	if errors.Is(err, workloadfed.ErrUnknownProvider) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown_provider"})
		return
	}
	if err != nil {
		h.logger.Error("keyset status lookup failed", slog.String("err", err.Error()))
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store_unavailable"})
		return
	}
	if h.cfg.RequireClientCert && !authorizeStatusCaller(status.SourceConfig, callerIDs, h.cfg.AllowedReaderSANs) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "publisher_forbidden"})
		return
	}

	resp := map[string]any{
		"provider_id":       status.ProviderID,
		"account_id":        status.AccountID,
		"policy_version":    status.PolicyVersion,
		"state":             string(status.IssuerState),
		"trust_mode":        string(status.TrustMode),
		"active_generation": status.ActiveGeneration,
		"checksum_sha256":   status.ChecksumSHA256,
		"key_count":         status.KeyCount,
	}
	if status.ConfirmedAt != nil {
		resp["confirmed_at"] = status.ConfirmedAt.UTC().Format(time.RFC3339Nano)
	}
	if status.StaleAfter != nil {
		resp["stale_after"] = status.StaleAfter.UTC().Format(time.RFC3339Nano)
	}
	writeJSON(w, http.StatusOK, resp)
}

// HandleInvalidations serves the monotonic cursor feed over
// kaname.federation_invalidation_events for Kaname and Kachō Gateway watchers.
func (h *Handler) HandleInvalidations(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authorization_header_forbidden"})
		return
	}
	callerIDs, ok := h.verifyClientCert(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "client_certificate_required"})
		return
	}
	if h.cfg.RequireClientCert && len(h.cfg.AllowedReaderSANs) > 0 && !anyMatch(callerIDs, h.cfg.AllowedReaderSANs) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "reader_forbidden"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}

	var afterSeq int64
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_after_seq"})
			return
		}
		afterSeq = parsed
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1000 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}

	events, err := h.cfg.Store.ListInvalidationEventsAfter(r.Context(), afterSeq, limit)
	if err != nil {
		h.logger.Error("invalidations feed query failed", slog.String("err", err.Error()))
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store_unavailable"})
		return
	}

	type wireEvent struct {
		Seq            int64  `json:"seq"`
		EventID        string `json:"event_id"`
		Kind           string `json:"kind"`
		AccountID      string `json:"account_id"`
		ObjectID       string `json:"object_id"`
		ObjectRevision int64  `json:"object_revision"`
		CommittedAt    string `json:"committed_at"`
	}
	wire := make([]wireEvent, 0, len(events))
	nextSeq := afterSeq
	for _, ev := range events {
		wire = append(wire, wireEvent{
			Seq:            ev.Seq,
			EventID:        ev.EventID,
			Kind:           string(ev.Kind),
			AccountID:      ev.AccountID,
			ObjectID:       ev.ObjectID,
			ObjectRevision: ev.ObjectRevision,
			CommittedAt:    ev.CommittedAt.UTC().Format(time.RFC3339Nano),
		})
		if ev.Seq > nextSeq {
			nextSeq = ev.Seq
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":   wire,
		"next_seq": nextSeq,
	})
}

func (h *Handler) verifyClientCert(r *http.Request) ([]string, bool) {
	if !h.cfg.RequireClientCert {
		return extractCertIdentities(r), true
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil, false
	}
	return certIdentities(r.TLS.VerifiedChains[0][0]), true
}

func extractCertIdentities(r *http.Request) []string {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		return certIdentities(r.TLS.VerifiedChains[0][0])
	}
	return nil
}

func certIdentities(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	var ids []string
	for _, u := range cert.URIs {
		if u != nil && u.String() != "" {
			ids = append(ids, u.String())
		}
	}
	for _, dns := range cert.DNSNames {
		if dns != "" {
			ids = append(ids, dns)
		}
	}
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
		ids = append(ids, cn)
	}
	return ids
}

func authorizeManagedPublisher(
	sourceConfig map[string]any,
	sourceRef, clusterID string,
	callerIDs []string,
	requireCert bool,
) (string, bool) {
	cfgRef, _ := sourceConfig["source_ref"].(string)
	if strings.TrimSpace(cfgRef) == "" || cfgRef != sourceRef {
		return "", false
	}
	if cfgCluster, ok := sourceConfig["cluster_id"].(string); ok && strings.TrimSpace(cfgCluster) != "" {
		if cfgCluster != clusterID {
			return "", false
		}
	}
	approvedSANs := stringListFromConfig(sourceConfig, "publisher_san")
	if !requireCert {
		if len(callerIDs) > 0 {
			return "mtls:" + callerIDs[0], true
		}
		return "managed_push:" + sourceRef, true
	}
	if len(approvedSANs) == 0 {
		return "", false
	}
	for _, cid := range callerIDs {
		if slices.Contains(approvedSANs, cid) {
			return "mtls:" + cid, true
		}
	}
	return "", false
}

func authorizeStatusCaller(sourceConfig map[string]any, callerIDs, allowedReaders []string) bool {
	if len(allowedReaders) > 0 && anyMatch(callerIDs, allowedReaders) {
		return true
	}
	approvedSANs := stringListFromConfig(sourceConfig, "publisher_san")
	if len(approvedSANs) == 0 {
		return len(allowedReaders) == 0
	}
	return anyMatch(callerIDs, approvedSANs)
}

func stringListFromConfig(cfg map[string]any, key string) []string {
	if cfg == nil {
		return nil
	}
	switch v := cfg[key].(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func anyMatch(actual, allowed []string) bool {
	for _, a := range actual {
		if slices.Contains(allowed, a) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// Compile-time check that *kanamepg.WorkloadFederationRepo satisfies Store.
var _ Store = (*kanamepg.WorkloadFederationRepo)(nil)

// FormatInvalidationFeedURL formats the internal cursor feed path with query parameters.
func FormatInvalidationFeedURL(baseURL string, afterSeq int64, limit int) string {
	return fmt.Sprintf("%s%s?after_seq=%d&limit=%d", strings.TrimRight(baseURL, "/"), InvalidationsPath, afterSeq, limit)
}
