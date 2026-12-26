// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package auditdelivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type sinkRoundTripFunc func(*http.Request) (*http.Response, error)

func (f sinkRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHTTPSink_ValidationAndReceiptVerification(t *testing.T) {
	t.Parallel()

	// Reject plain HTTP, userinfo, and Authorization static headers.
	if _, err := NewHTTPSink(HTTPSinkConfig{EndpointURL: "http://siem.internal/ingest"}); err == nil {
		t.Fatal("expected plain http EndpointURL to be rejected")
	}
	if _, err := NewHTTPSink(HTTPSinkConfig{EndpointURL: "https://user:pass@siem.internal/ingest"}); err == nil {
		t.Fatal("expected userinfo in EndpointURL to be rejected")
	}
	if _, err := NewHTTPSink(HTTPSinkConfig{
		EndpointURL:   "https://siem.internal/ingest",
		StaticHeaders: map[string]string{"Authorization": "Bearer leak"},
	}); err == nil {
		t.Fatal("expected Authorization static header to be rejected")
	}

	now := time.Date(2026, 12, 23, 14, 30, 0, 0, time.UTC)
	records := []Record{
		{
			EventID:         "evt_1",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc_1",
			CreatedAt:       now,
			Payload:         map[string]any{"provider_id": "wip_1", "outcome": "accepted"},
		},
		{
			EventID:         "evt_2",
			EventType:       "iam.workload_federation.binding_revoked",
			TenantAccountID: "acc_1",
			CreatedAt:       now.Add(time.Second),
			Payload:         map[string]any{"credential_id": "cred_2"},
		},
		{
			EventID:         "evt_3",
			EventType:       "iam.service_account.disabled",
			TenantAccountID: "acc_2",
			CreatedAt:       now.Add(2 * time.Second),
			Payload:         map[string]any{"sva_id": "sva_9"},
		},
	}

	// Partial receipt: evt_1 acked, evt_2 rejected, evt_3 omitted, evt_ghost unknown.
	var sawClusterHeader string
	sink, err := NewHTTPSink(HTTPSinkConfig{
		EndpointURL:   "https://siem.platform.internal/v1/audit/batches",
		StaticHeaders: map[string]string{"X-Source-Cluster": "prod-eu-1"},
		HTTPClient: &http.Client{
			Transport: sinkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				sawClusterHeader = r.Header.Get("X-Source-Cluster")
				var req siemBatchRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode batch request: %v", err)
				}
				if len(req.Events) != 3 {
					t.Errorf("expected 3 events posted, got %d", len(req.Events))
				}
				respBody, _ := json.Marshal(siemBatchResponse{
					Acknowledged: map[string]string{
						"evt_1":     now.Add(5 * time.Second).Format(time.RFC3339Nano),
						"evt_ghost": now.Add(5 * time.Second).Format(time.RFC3339Nano),
					},
					Rejected: map[string]string{
						"evt_2": "downstream_throttle",
					},
				})
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(respBody)),
				}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSink: %v", err)
	}

	receipt, err := sink.DeliverBatch(context.Background(), records)
	if err != nil {
		t.Fatalf("DeliverBatch: %v", err)
	}
	if sawClusterHeader != "prod-eu-1" {
		t.Fatalf("expected X-Source-Cluster header, got %q", sawClusterHeader)
	}
	if len(receipt.Acknowledged) != 1 {
		t.Fatalf("expected exactly 1 acknowledged event (ignoring evt_ghost and omitted evt_3), got %+v", receipt.Acknowledged)
	}
	if _, ok := receipt.Acknowledged["evt_1"]; !ok {
		t.Fatalf("expected evt_1 acknowledged, got %+v", receipt.Acknowledged)
	}
	if receipt.Rejected["evt_2"] != "downstream_throttle" {
		t.Fatalf("expected evt_2 rejection reason preserved, got %+v", receipt.Rejected)
	}
	if _, ok := receipt.Acknowledged["evt_3"]; ok {
		t.Fatal("omitted evt_3 MUST NOT be acknowledged on HTTP 200")
	}
}

func TestHTTPSink_SecretRefusalBare200And503Retry(t *testing.T) {
	t.Parallel()

	called := false
	sinkSecret, err := NewHTTPSink(HTTPSinkConfig{
		EndpointURL: "https://siem.platform.internal/v1/audit/batches",
		HTTPClient: &http.Client{
			Transport: sinkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSink: %v", err)
	}

	_, err = sinkSecret.DeliverBatch(context.Background(), []Record{{
		EventID:         "evt_secret",
		EventType:       "iam.workload_federation.token_exchanged",
		TenantAccountID: "acc_1",
		CreatedAt:       time.Now().UTC(),
		Payload:         map[string]any{"subject_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig12345678"},
	}})
	if !errors.Is(err, ErrSecretMaterialDetected) {
		t.Fatalf("expected ErrSecretMaterialDetected, got %v", err)
	}
	if called {
		t.Fatal("sink MUST NOT make an HTTP call when secret material is detected")
	}

	// Bare 200 OK with empty JSON acknowledges ZERO events.
	bareSink, err := NewHTTPSink(HTTPSinkConfig{
		EndpointURL: "https://siem.platform.internal/v1/audit/batches",
		HTTPClient: &http.Client{
			Transport: sinkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSink bare: %v", err)
	}
	bareRec, err := bareSink.DeliverBatch(context.Background(), []Record{{
		EventID:         "evt_bare",
		EventType:       "iam.workload_federation.token_exchanged",
		TenantAccountID: "acc_1",
		CreatedAt:       time.Now().UTC(),
		Payload:         map[string]any{"outcome": "accepted"},
	}})
	if err != nil {
		t.Fatalf("bare 200 returned unexpected error: %v", err)
	}
	if len(bareRec.Acknowledged) != 0 {
		t.Fatalf("bare 200 OK MUST acknowledge 0 events without per-event_id receipts, got %+v", bareRec.Acknowledged)
	}

	// HTTP 503 returns error and empty receipt so Shipper retries with backoff.
	errSink, err := NewHTTPSink(HTTPSinkConfig{
		EndpointURL: "https://siem.platform.internal/v1/audit/batches",
		HTTPClient: &http.Client{
			Transport: sinkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable"))}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSink 503: %v", err)
	}
	rec503, err := errSink.DeliverBatch(context.Background(), []Record{{
		EventID:         "evt_503",
		EventType:       "iam.workload_federation.binding_revoked",
		TenantAccountID: "acc_1",
		CreatedAt:       time.Now().UTC(),
		Payload:         map[string]any{"credential_id": "cred_1"},
	}})
	if err == nil || len(rec503.Acknowledged) != 0 {
		t.Fatalf("expected 503 error and empty receipt, got receipt=%+v err=%v", rec503, err)
	}

	// HTTP 302 redirect fails closed.
	redirSink, err := NewHTTPSink(HTTPSinkConfig{
		EndpointURL: "https://siem.platform.internal/v1/audit/batches",
		HTTPClient: &http.Client{
			Transport: sinkRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"https://evil.example/ingest"}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSink redirect: %v", err)
	}
	if _, err := redirSink.DeliverBatch(context.Background(), []Record{{
		EventID:         "evt_redir",
		EventType:       "iam.workload_federation.token_exchanged",
		TenantAccountID: "acc_1",
		CreatedAt:       time.Now().UTC(),
		Payload:         map[string]any{"outcome": "accepted"},
	}}); !errors.Is(err, ErrRedirectForbidden) {
		t.Fatalf("expected ErrRedirectForbidden on 302, got %v", err)
	}
}
