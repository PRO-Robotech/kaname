// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case l.conns <- c2:
		return c1, nil
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr("sink.e2e.internal:18443") }

func newInProcessHTTPSPair(t *testing.T, store *sinkStore) *auditdelivery.HTTPSink {
	t.Helper()

	cert, err := generateRogueCert()
	if err != nil {
		t.Fatalf("generate test TLS cert: %v", err)
	}
	parsedCert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse test TLS cert: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsedCert)

	ln := newPipeListener()
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	srv := &http.Server{
		Handler:           newSIEMHandler(store),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			t.Errorf("in-process TLS SIEM server error: %v", err)
		}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return ln.Dial()
			},
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "sink.e2e.internal",
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	httpSink, err := auditdelivery.NewHTTPSink(auditdelivery.HTTPSinkConfig{
		EndpointURL: "https://sink.e2e.internal:18443/v1/siem/batches",
		HTTPClient:  client,
	})
	if err != nil {
		t.Fatalf("NewHTTPSink: %v", err)
	}
	return httpSink
}

func postControl(t *testing.T, store *sinkStore, path string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, nil)
	newControlHandler(store).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("control POST %s returned HTTP %d: %s", path, rec.Code, rec.Body.String())
	}
}

func TestE2ESinkAndHTTPSinkContractOverHTTPS(t *testing.T) {
	store := newSinkStore()
	httpSink := newInProcessHTTPSPair(t, store)

	now := time.Now().UTC().Truncate(time.Second)
	records := []auditdelivery.Record{
		{
			EventID:         "evt-r4-001",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc-a",
			CreatedAt:       now,
			Payload:         map[string]any{"provider_id": "ei-a"},
		},
		{
			EventID:         "evt-r4-002",
			EventType:       "iam.sa_key.revoked",
			TenantAccountID: "acc-a",
			CreatedAt:       now.Add(time.Second),
			Payload:         map[string]any{"key_id": "sak-a"},
		},
		{
			EventID:         "evt-r4-003",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc-b",
			CreatedAt:       now.Add(2 * time.Second),
			Payload:         map[string]any{"provider_id": "ei-b"},
		},
	}

	before := time.Now().UTC().Add(-time.Second)
	receipt, err := httpSink.DeliverBatch(context.Background(), records)
	after := time.Now().UTC().Add(time.Second)
	if err != nil {
		t.Fatalf("DeliverBatch: %v", err)
	}

	if len(receipt.Rejected) != 0 {
		t.Fatalf("expected 0 rejected events, got %v", receipt.Rejected)
	}
	if len(receipt.Acknowledged) != len(records) {
		t.Fatalf("expected %d acknowledged events, got %d (%v)", len(records), len(receipt.Acknowledged), receipt.Acknowledged)
	}
	for _, rec := range records {
		ackAt, ok := receipt.Acknowledged[rec.EventID]
		if !ok {
			t.Fatalf("missing acknowledgment for %s", rec.EventID)
		}
		if ackAt.Before(before) || ackAt.After(after) {
			t.Fatalf("ack timestamp for %s out of range: got %s, want [%s, %s]", rec.EventID, ackAt, before, after)
		}
	}

	store.mu.Lock()
	unique := len(store.siemOrder)
	secretHits := store.siemRawSecretHit
	store.mu.Unlock()
	if unique != len(records) || secretHits != 0 {
		t.Fatalf("unexpected sink store state: unique=%d secretHits=%d", unique, secretHits)
	}
}

func TestE2ESinkMalformedReceiptFailsClosedOverHTTPS(t *testing.T) {
	store := newSinkStore()
	httpSink := newInProcessHTTPSPair(t, store)

	postControl(t, store, "/siem/corrupt-receipt-next?n=1")

	records := []auditdelivery.Record{
		{
			EventID:         "evt-bad-rcpt-1",
			EventType:       "iam.sa_key.revoked",
			TenantAccountID: "acc-a",
			CreatedAt:       time.Now().UTC(),
			Payload:         map[string]any{"key_id": "sak-1"},
		},
	}

	// First delivery receives malformed "rcpt-1" -> HTTPSink MUST fail closed.
	receipt, err := httpSink.DeliverBatch(context.Background(), records)
	if err != nil {
		t.Fatalf("DeliverBatch with corrupt receipt returned transport error: %v", err)
	}
	if len(receipt.Acknowledged) != 0 {
		t.Fatalf("expected 0 acknowledged events on malformed receipt, got %v", receipt.Acknowledged)
	}
	if reason := receipt.Rejected["evt-bad-rcpt-1"]; reason != "invalid_receipt_timestamp" {
		t.Fatalf("expected invalid_receipt_timestamp rejection, got %q (all=%v)", reason, receipt.Rejected)
	}

	// Retry once sink resumes returning RFC3339Nano -> MUST acknowledge cleanly.
	receipt2, err := httpSink.DeliverBatch(context.Background(), records)
	if err != nil {
		t.Fatalf("retry DeliverBatch: %v", err)
	}
	if len(receipt2.Rejected) != 0 || len(receipt2.Acknowledged) != 1 {
		t.Fatalf("expected clean ack on retry, got ack=%v rej=%v", receipt2.Acknowledged, receipt2.Rejected)
	}
}

func TestE2ESinkTransient503ThenRecoverOverHTTPS(t *testing.T) {
	store := newSinkStore()
	httpSink := newInProcessHTTPSPair(t, store)

	postControl(t, store, "/siem/fail-next?n=1")

	records := []auditdelivery.Record{
		{
			EventID:         "evt-503-1",
			EventType:       "iam.sa_key.revoked",
			TenantAccountID: "acc-a",
			CreatedAt:       time.Now().UTC(),
			Payload:         map[string]any{"key_id": "sak-1"},
		},
	}

	receipt, err := httpSink.DeliverBatch(context.Background(), records)
	if err == nil || len(receipt.Acknowledged) != 0 {
		t.Fatalf("expected 503 error and 0 acks, got err=%v ack=%v", err, receipt.Acknowledged)
	}

	receipt2, err := httpSink.DeliverBatch(context.Background(), records)
	if err != nil || len(receipt2.Rejected) != 0 || len(receipt2.Acknowledged) != 1 {
		t.Fatalf("expected recovery ack after 503, got err=%v ack=%v rej=%v", err, receipt2.Acknowledged, receipt2.Rejected)
	}
}
