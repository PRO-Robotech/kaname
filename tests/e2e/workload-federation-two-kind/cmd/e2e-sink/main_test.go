// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
		EndpointURL:  "https://sink.e2e.internal:18443/v1/siem/batches",
		ExpectedSink: auditdelivery.DefaultSIEMSinkName,
		HTTPClient:   client,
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

func TestE2ESinkRetriesFailedSyncAndScopesConflictsBySource(t *testing.T) {
	stateDir := t.TempDir()
	store, err := openSinkStore(stateDir, "siem", "kaname-iam-audit-v1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	post := func(source, revision string, wantStatus int) (map[string]siemReceiptWire, map[string]string) {
		t.Helper()
		body, err := json.Marshal(map[string][]siemEventWire{"events": {{
			EventID: "shared-event-id", EventType: "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc-a", CreatedAt: "2026-12-27T00:00:00Z", Payload: map[string]any{"revision": revision},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/siem/batches", bytes.NewReader(body))
		req.Header.Set("X-Source-Cluster", source)
		response := httptest.NewRecorder()
		newSIEMHandler(store).ServeHTTP(response, req)
		if response.Code != wantStatus {
			t.Fatalf("got HTTP %d, want %d: %s", response.Code, wantStatus, response.Body.String())
		}
		if wantStatus != http.StatusOK {
			return nil, nil
		}
		var result struct {
			Receipts map[string]siemReceiptWire `json:"receipts"`
			Rejected map[string]string          `json:"rejected"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.Receipts, result.Rejected
	}

	postControl(t, store, "/siem/fail-sync-next?n=2")
	post("source-a", "first", http.StatusInternalServerError)
	post("source-a", "first", http.StatusInternalServerError)
	if len(store.siemOrder) != 0 || len(store.unsyncedWAL) != 1 {
		t.Fatalf("failed fsync published or appended duplicate rows: durable=%d staged=%d", len(store.siemOrder), len(store.unsyncedWAL))
	}

	beforeSync := time.Now().UTC()
	first, rejected := post("source-a", "first", http.StatusOK)
	firstReceipt := first["shared-event-id"]
	ackTime, err := time.Parse(time.RFC3339Nano, firstReceipt.AcknowledgedAt)
	if len(rejected) != 0 || firstReceipt.ReceiptID == "" || err != nil || ackTime.Before(beforeSync) {
		t.Fatalf("missing durable receipt after retry: receipts=%v rejected=%v", first, rejected)
	}

	conflict, rejected := post("source-a", "changed", http.StatusOK)
	if len(conflict) != 0 || rejected["shared-event-id"] != siemIntegrityConflict {
		t.Fatalf("changed content must be rejected: receipts=%v rejected=%v", conflict, rejected)
	}
	other, rejected := post("source-b", "changed", http.StatusOK)
	otherReceipt := other["shared-event-id"]
	if len(rejected) != 0 || otherReceipt.ReceiptID == "" || otherReceipt.ReceiptID == firstReceipt.ReceiptID {
		t.Fatalf("another source must have its own record: receipts=%v rejected=%v", other, rejected)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := openSinkStore(stateDir, "siem", "kaname-iam-audit-v1")
	if err != nil {
		t.Fatal(err)
	}
	store = restarted
	repeated, rejected := post("source-a", "first", http.StatusOK)
	if len(rejected) != 0 || repeated["shared-event-id"].ReceiptID != firstReceipt.ReceiptID || store.walRowsPersisted != 2 {
		t.Fatalf("restart must preserve both source keys and reuse the receipt: receipts=%v rejected=%v rows=%d",
			repeated, rejected, store.walRowsPersisted)
	}
}

func TestE2ESinkAndHTTPSinkDurableReceiptContractAndRestartPersistence(t *testing.T) {
	stateDir := t.TempDir()
	store, err := openSinkStore(stateDir, auditdelivery.DefaultSIEMSinkName, "kaname-iam-audit-v1")
	if err != nil {
		t.Fatalf("openSinkStore: %v", err)
	}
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
		dr, ok := receipt.Acknowledged[rec.EventID]
		if !ok {
			t.Fatalf("missing acknowledgment for %s", rec.EventID)
		}
		wantChecksum, cerr := auditdelivery.ComputeEventChecksumSHA256(rec)
		if cerr != nil {
			t.Fatalf("ComputeEventChecksumSHA256: %v", cerr)
		}
		if dr.Sink != auditdelivery.DefaultSIEMSinkName || dr.Stream != "kaname-iam-audit-v1" || dr.ReceiptID == "" || dr.ChecksumSHA256 != wantChecksum {
			t.Fatalf("unexpected durable receipt for %s: %+v (want checksum %s)", rec.EventID, dr, wantChecksum)
		}
		if dr.AcknowledgedAt.Before(before) || dr.AcknowledgedAt.After(after) {
			t.Fatalf("ack timestamp for %s out of range: got %s, want [%s, %s]", rec.EventID, dr.AcknowledgedAt, before, after)
		}
	}

	// Simulate sink process restart against the same disk WAL directory and verify
	// all events reload with 0 logical duplicates and tenant-scoped reader isolation.
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	restarted, err := openSinkStore(stateDir, auditdelivery.DefaultSIEMSinkName, "kaname-iam-audit-v1")
	if err != nil {
		t.Fatalf("reopen sink store: %v", err)
	}
	defer func() { _ = restarted.Close() }()

	recStats := httptest.NewRecorder()
	newControlHandler(restarted).ServeHTTP(recStats, httptest.NewRequest(http.MethodGet, "/siem/stats", nil))
	var stats struct {
		UniqueEvents      int `json:"unique_events"`
		WALRowsPersisted  int `json:"wal_rows_persisted"`
		LogicalDuplicates int `json:"logical_duplicates"`
		ReloadedFromDisk  int `json:"reloaded_from_disk"`
		RawSecretMatches  int `json:"raw_secret_matches"`
	}
	if err := json.Unmarshal(recStats.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.UniqueEvents != 3 || stats.WALRowsPersisted != 3 || stats.LogicalDuplicates != 0 || stats.ReloadedFromDisk != 3 || stats.RawSecretMatches != 0 {
		t.Fatalf("unexpected restarted stats: %+v", stats)
	}

	recAccB := httptest.NewRecorder()
	newControlHandler(restarted).ServeHTTP(recAccB, httptest.NewRequest(http.MethodGet, "/siem/events?tenant_account_id=acc-b", nil))
	var accBResp struct {
		Count  int                `json:"count"`
		Events []siemEventSummary `json:"events"`
	}
	if err := json.Unmarshal(recAccB.Body.Bytes(), &accBResp); err != nil {
		t.Fatalf("decode tenant events: %v", err)
	}
	if accBResp.Count != 1 || accBResp.Events[0].EventID != "evt-r4-003" {
		t.Fatalf("expected isolated acc-b view with 1 event, got %+v", accBResp)
	}
}

func TestE2ESinkMalformedReceiptFailsClosedOverHTTPS(t *testing.T) {
	store, err := openSinkStore(t.TempDir(), auditdelivery.DefaultSIEMSinkName, "kaname-iam-audit-v1")
	if err != nil {
		t.Fatalf("openSinkStore: %v", err)
	}
	defer func() { _ = store.Close() }()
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

	// First delivery receives malformed timestamp/checksum -> HTTPSink MUST fail closed.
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

	// Retry once sink resumes returning valid structured receipts -> MUST acknowledge cleanly with 0 logical duplicates.
	receipt2, err := httpSink.DeliverBatch(context.Background(), records)
	if err != nil {
		t.Fatalf("retry DeliverBatch: %v", err)
	}
	if len(receipt2.Rejected) != 0 || len(receipt2.Acknowledged) != 1 {
		t.Fatalf("expected clean ack on retry, got ack=%v rej=%v", receipt2.Acknowledged, receipt2.Rejected)
	}
	store.mu.Lock()
	walRows := store.walRowsPersisted
	unique := len(store.siemOrder)
	store.mu.Unlock()
	if walRows != 1 || unique != 1 {
		t.Fatalf("expected deduplicated WAL (1 row, 1 unique), got walRows=%d unique=%d", walRows, unique)
	}
}

func TestE2ESinkTransient503LostAckAndPartialAckOverHTTPS(t *testing.T) {
	store, err := openSinkStore(t.TempDir(), auditdelivery.DefaultSIEMSinkName, "kaname-iam-audit-v1")
	if err != nil {
		t.Fatalf("openSinkStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	httpSink := newInProcessHTTPSPair(t, store)

	now := time.Now().UTC()

	// 1. Transient 503 fails closed, then recovers.
	postControl(t, store, "/siem/fail-next?n=1")
	rec503 := []auditdelivery.Record{{
		EventID:         "evt-503-1",
		EventType:       "iam.sa_key.revoked",
		TenantAccountID: "acc-a",
		CreatedAt:       now,
		Payload:         map[string]any{"key_id": "sak-1"},
	}}
	receipt, err := httpSink.DeliverBatch(context.Background(), rec503)
	if err == nil || len(receipt.Acknowledged) != 0 {
		t.Fatalf("expected 503 error and 0 acks, got err=%v ack=%v", err, receipt.Acknowledged)
	}
	receipt2, err := httpSink.DeliverBatch(context.Background(), rec503)
	if err != nil || len(receipt2.Rejected) != 0 || len(receipt2.Acknowledged) != 1 {
		t.Fatalf("expected recovery ack after 503, got err=%v ack=%v rej=%v", err, receipt2.Acknowledged, receipt2.Rejected)
	}

	// 2. Lost ACK after durable fsync -> retry succeeds with 0 logical duplicates.
	postControl(t, store, "/siem/drop-ack-next?n=1")
	recLost := []auditdelivery.Record{{
		EventID:         "evt-lost-ack-1",
		EventType:       "iam.sa_key.revoked",
		TenantAccountID: "acc-a",
		CreatedAt:       now.Add(time.Second),
		Payload:         map[string]any{"key_id": "sak-2"},
	}}
	lostRcpt, lostErr := httpSink.DeliverBatch(context.Background(), recLost)
	if lostErr == nil || len(lostRcpt.Acknowledged) != 0 {
		t.Fatalf("expected transport error on dropped ACK, got err=%v ack=%v", lostErr, lostRcpt.Acknowledged)
	}
	recovRcpt, recovErr := httpSink.DeliverBatch(context.Background(), recLost)
	if recovErr != nil || len(recovRcpt.Acknowledged) != 1 {
		t.Fatalf("expected clean deduplicated receipt after lost ACK retry, got err=%v ack=%v", recovErr, recovRcpt.Acknowledged)
	}

	// 3. Partial ACK -> only even-indexed event acknowledged, odd rejected until retry.
	postControl(t, store, "/siem/partial-ack-next?n=1")
	recPartial := []auditdelivery.Record{
		{
			EventID:         "evt-partial-0",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc-a",
			CreatedAt:       now.Add(2 * time.Second),
			Payload:         map[string]any{"seq": 0},
		},
		{
			EventID:         "evt-partial-1",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc-a",
			CreatedAt:       now.Add(3 * time.Second),
			Payload:         map[string]any{"seq": 1},
		},
	}
	partRcpt, partErr := httpSink.DeliverBatch(context.Background(), recPartial)
	if partErr != nil || len(partRcpt.Acknowledged) != 1 || partRcpt.Rejected["evt-partial-1"] != "transient_shard_busy" {
		t.Fatalf("unexpected partial ACK result: err=%v ack=%v rej=%v", partErr, partRcpt.Acknowledged, partRcpt.Rejected)
	}
	partRetry, partRetryErr := httpSink.DeliverBatch(context.Background(), recPartial[1:])
	if partRetryErr != nil || len(partRetry.Acknowledged) != 1 {
		t.Fatalf("unexpected partial retry result: err=%v ack=%v", partRetryErr, partRetry.Acknowledged)
	}

	store.mu.Lock()
	walRows := store.walRowsPersisted
	unique := len(store.siemOrder)
	dedupHits := store.redeliveredDedupHit
	store.mu.Unlock()
	if walRows != 4 || unique != 4 || dedupHits != 1 {
		t.Fatalf("expected 4 unique WAL rows with 0 duplicates and 1 redelivery dedup hit, got walRows=%d unique=%d dedupHits=%d",
			walRows, unique, dedupHits)
	}
}
