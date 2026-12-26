// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package auditdelivery

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrRedirectForbidden is returned when the SIEM sink responds with an HTTP 3xx redirect.
var ErrRedirectForbidden = errors.New("auditdelivery: HTTP redirects are forbidden for SIEM delivery")

// HTTPSinkConfig configures a production HTTPS/mTLS SIEM delivery sink.
type HTTPSinkConfig struct {
	// EndpointURL must be an HTTPS URL without embedded userinfo.
	EndpointURL string
	// HTTPClient is an optional mTLS-configured HTTP client. Redirects are
	// always disabled regardless of the supplied client configuration.
	HTTPClient *http.Client
	// MaxResponseBytes caps the receipt response body read (defaults to 1 MiB).
	MaxResponseBytes int64
	// StaticHeaders adds optional non-secret routing headers (for example
	// X-Source-Cluster). Authorization/Cookie headers are rejected.
	StaticHeaders map[string]string
}

// HTTPSink implements Sink over HTTPS/mTLS and enforces explicit per-event_id
// delivery receipts (ADR-0004, ADR-0005, kaname#1199).
type HTTPSink struct {
	endpointURL      string
	client           *http.Client
	maxResponseBytes int64
	headers          map[string]string
}

// NewHTTPSink constructs a receipt-verifying HTTPS SIEM sink.
func NewHTTPSink(cfg HTTPSinkConfig) (*HTTPSink, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.EndpointURL))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("auditdelivery: EndpointURL must be a valid https URL without userinfo")
	}

	headers := make(map[string]string, len(cfg.StaticHeaders))
	for k, v := range cfg.StaticHeaders {
		key := strings.TrimSpace(k)
		lower := strings.ToLower(key)
		if key == "" {
			continue
		}
		if lower == "authorization" || lower == "cookie" || lower == "proxy-authorization" {
			return nil, fmt.Errorf("auditdelivery: header %q is forbidden on mTLS SIEM sink", key)
		}
		headers[key] = v
	}

	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = 1 << 20
	}

	var client *http.Client
	if cfg.HTTPClient == nil {
		client = &http.Client{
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
	} else {
		cloned := *cfg.HTTPClient
		if cloned.Timeout <= 0 {
			cloned.Timeout = 10 * time.Second
		}
		cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
			return ErrRedirectForbidden
		}
		client = &cloned
	}

	return &HTTPSink{
		endpointURL:      u.String(),
		client:           client,
		maxResponseBytes: maxResp,
		headers:          headers,
	}, nil
}

type siemEventWire struct {
	EventID         string         `json:"event_id"`
	EventType       string         `json:"event_type"`
	TenantAccountID string         `json:"tenant_account_id"`
	CreatedAt       string         `json:"created_at"`
	Payload         map[string]any `json:"payload"`
}

type siemBatchRequest struct {
	Events []siemEventWire `json:"events"`
}

type siemBatchResponse struct {
	Acknowledged map[string]string `json:"acknowledged"`
	Rejected     map[string]string `json:"rejected"`
}

// DeliverBatch posts one batch of validated audit records to the SIEM sink and
// returns ONLY explicit per-event_id receipts for IDs present in the batch.
// A bare HTTP 200 without explicit per-event_id acknowledgments acknowledges zero records.
func (s *HTTPSink) DeliverBatch(ctx context.Context, records []Record) (BatchReceipt, error) {
	receipt := BatchReceipt{
		Acknowledged: make(map[string]time.Time),
		Rejected:     make(map[string]string),
	}
	if len(records) == 0 {
		return receipt, nil
	}

	sentIDs := make(map[string]struct{}, len(records))
	wireEvents := make([]siemEventWire, 0, len(records))
	for _, rec := range records {
		if strings.TrimSpace(rec.EventID) == "" {
			return receipt, errors.New("auditdelivery: record missing event_id")
		}
		if err := ValidatePayloadNoSecrets(rec.Payload); err != nil {
			return receipt, err
		}
		sentIDs[rec.EventID] = struct{}{}
		wireEvents = append(wireEvents, siemEventWire{
			EventID:         rec.EventID,
			EventType:       rec.EventType,
			TenantAccountID: rec.TenantAccountID,
			CreatedAt:       rec.CreatedAt.UTC().Format(time.RFC3339Nano),
			Payload:         rec.Payload,
		})
	}

	bodyBytes, err := json.Marshal(siemBatchRequest{Events: wireEvents})
	if err != nil {
		return receipt, fmt.Errorf("auditdelivery: encode SIEM batch: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return receipt, fmt.Errorf("auditdelivery: build SIEM request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}

	resp, err := s.client.Do(req) // #nosec G704 -- адрес SIEM-приёмника задан явной операторской конфигурацией с обязательным HTTPS
	if err != nil {
		return receipt, fmt.Errorf("auditdelivery: post SIEM batch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return receipt, ErrRedirectForbidden
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, s.maxResponseBytes+1))
	if err != nil {
		return receipt, fmt.Errorf("auditdelivery: read SIEM response: %w", err)
	}
	if int64(len(respBody)) > s.maxResponseBytes {
		return receipt, fmt.Errorf("auditdelivery: SIEM receipt body exceeds %d bytes", s.maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return receipt, fmt.Errorf("auditdelivery: SIEM sink returned HTTP %d", resp.StatusCode)
	}

	var parsed siemBatchResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return receipt, fmt.Errorf("auditdelivery: decode SIEM receipt JSON: %w", err)
	}

	for id, rawTS := range parsed.Acknowledged {
		if _, ok := sentIDs[id]; !ok {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rawTS))
		if err != nil {
			receipt.Rejected[id] = "invalid_receipt_timestamp"
			continue
		}
		receipt.Acknowledged[id] = ts.UTC()
	}
	for id, reason := range parsed.Rejected {
		if _, ok := sentIDs[id]; !ok {
			continue
		}
		// Conflicting ack + reject for the same event_id fails closed to retry.
		delete(receipt.Acknowledged, id)
		receipt.Rejected[id] = strings.TrimSpace(reason)
	}
	return receipt, nil
}
