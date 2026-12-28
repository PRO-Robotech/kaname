// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package auditdelivery

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type memoryOutboxStore struct {
	mu      sync.Mutex
	records map[string]*memoryOutboxRow
	order   []string
}

type memoryOutboxRow struct {
	rec       Record
	status    string
	sentAt    *time.Time
	receipt   DeliveryReceipt
	lastError string
}

func newMemoryOutboxStore() *memoryOutboxStore {
	return &memoryOutboxStore{records: make(map[string]*memoryOutboxRow)}
}

func (m *memoryOutboxStore) add(r Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[r.EventID] = &memoryOutboxRow{rec: r, status: "pending"}
	m.order = append(m.order, r.EventID)
}

func (m *memoryOutboxStore) ClaimPending(_ context.Context, now time.Time, limit int, emergencyOnly bool) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for _, id := range m.order {
		row := m.records[id]
		if row.status != "pending" || row.rec.NextAttemptAt.After(now) {
			continue
		}
		if emergencyOnly && !IsEmergencyRevocationEvent(row.rec.EventType) {
			continue
		}
		out = append(out, row.rec)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *memoryOutboxStore) MarkDelivered(_ context.Context, acked map[string]DeliveryReceipt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, rcpt := range acked {
		if row, ok := m.records[id]; ok {
			t := rcpt.AcknowledgedAt.UTC()
			row.status = "sent"
			row.sentAt = &t
			row.receipt = rcpt
			row.lastError = ""
		}
	}
	return nil
}

func (m *memoryOutboxStore) MarkRetry(_ context.Context, eventID string, nextAttempt time.Time, lastError string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if row, ok := m.records[eventID]; ok {
		row.rec.Attempts++
		row.rec.NextAttemptAt = nextAttempt
		row.lastError = lastError
	}
	return nil
}

func (m *memoryOutboxStore) PendingCount(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var cnt int64
	for _, row := range m.records {
		if row.status == "pending" {
			cnt++
		}
	}
	return cnt, nil
}

type faultInjectingSIEMSink struct {
	mu           sync.Mutex
	outage       bool
	partialAck   bool
	received     []Record
	receivedByID map[string]int
}

func newFaultSIEMSink() *faultInjectingSIEMSink {
	return &faultInjectingSIEMSink{receivedByID: make(map[string]int)}
}

func (s *faultInjectingSIEMSink) DeliverBatch(_ context.Context, records []Record) (BatchReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.outage {
		return BatchReceipt{}, errors.New("siem sink 503 unavailable")
	}
	receipt := BatchReceipt{
		Acknowledged: make(map[string]DeliveryReceipt, len(records)),
		Rejected:     make(map[string]string),
	}
	for i, r := range records {
		if s.partialAck && i%2 == 1 {
			receipt.Rejected[r.EventID] = "transient_shard_timeout"
			continue
		}
		if s.receivedByID[r.EventID] == 0 {
			s.received = append(s.received, r)
		}
		s.receivedByID[r.EventID]++
		csum, err := ComputeEventChecksumSHA256(r)
		if err != nil {
			return BatchReceipt{}, err
		}
		receipt.Acknowledged[r.EventID] = DeliveryReceipt{
			Sink:           DefaultSIEMSinkName,
			Stream:         "kaname-iam-audit-v1",
			ReceiptID:      fmt.Sprintf("mem-rcpt-%s", r.EventID),
			ChecksumSHA256: csum,
			AcknowledgedAt: time.Now().UTC(),
		}
	}
	return receipt, nil
}

func TestShipper_OutagePartialAcksDedupContinuityAndEmergencyReserve(t *testing.T) {
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	store := newMemoryOutboxStore()
	sink := newFaultSIEMSink()

	shipper, err := NewShipper(ShipperConfig{
		Store:            store,
		Sink:             sink,
		BatchSize:        20,
		BaseBackoff:      time.Second,
		MaxBackoff:       10 * time.Second,
		MaxOutboxDepth:   10,
		EmergencyReserve: 3, // reserve slots 7..9 for emergency revocations
		Clock:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify EmergencyReserve admission policy.
	if err := shipper.AdmitEnqueue(7, "iam.workload_federation.token_exchanged"); !errors.Is(err, ErrOutboxReserveExhausted) {
		t.Fatalf("expected routine event blocked inside emergency reserve, got %v", err)
	}
	if err := shipper.AdmitEnqueue(7, "iam.workload_federation.binding_revoked"); err != nil {
		t.Fatalf("expected emergency revocation admitted inside reserve, got %v", err)
	}
	if err := shipper.AdmitEnqueue(10, "iam.workload_federation.binding_revoked"); !errors.Is(err, ErrOutboxReserveExhausted) {
		t.Fatalf("expected hard ceiling enforced at maxOutboxDepth, got %v", err)
	}

	// 2. Seed 8 valid events across 2 tenant accounts (including 2 emergency revocations).
	var expected []Record
	for i := 0; i < 6; i++ {
		acc := "acc_alpha"
		if i%2 == 1 {
			acc = "acc_beta"
		}
		rec := Record{
			EventID:         fmt.Sprintf("evt_%022d", i+1),
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: acc,
			Payload:         map[string]any{"actor_id": "sva_1", "outcome": "accepted", "subject_hash": "sha256:abc"},
			CreatedAt:       now,
			NextAttemptAt:   now,
		}
		store.add(rec)
		expected = append(expected, rec)
	}
	for i := 0; i < 2; i++ {
		acc := "acc_alpha"
		if i == 1 {
			acc = "acc_beta"
		}
		rec := Record{
			EventID:         fmt.Sprintf("evt_%022d", 100+i),
			EventType:       "iam.workload_federation.binding_revoked",
			TenantAccountID: acc,
			Payload:         map[string]any{"actor": "usr_1", "credential_id": "soc_1"},
			CreatedAt:       now,
			NextAttemptAt:   now,
		}
		store.add(rec)
		expected = append(expected, rec)
	}

	// 3. During total SIEM outage, 0 events are marked delivered and all are retried with backoff.
	// Because pending=8 >= 7 (maxOutboxDepth - emergencyReserve), emergency events are claimed first!
	sink.outage = true
	n, err := shipper.ShipOnce(context.Background())
	if err == nil || n != 0 {
		t.Fatalf("outage ship unexpected: n=%d err=%v", n, err)
	}
	pending, _ := store.PendingCount(context.Background())
	if pending != 8 {
		t.Fatalf("expected all 8 events still pending after outage, got %d", pending)
	}

	// 4. Advance past backoff, turn on partial acknowledgments -> half succeed, half retry.
	now = now.Add(2 * time.Second)
	sink.outage = false
	sink.partialAck = true
	n, err = shipper.ShipOnce(context.Background())
	if err != nil || n == 0 {
		t.Fatalf("partial ack ship failed: n=%d err=%v", n, err)
	}

	// 5. Turn off partial acks, advance clock, drain until 0 pending.
	sink.partialAck = false
	for iter := 0; iter < 5; iter++ {
		now = now.Add(5 * time.Second)
		if _, err := shipper.ShipOnce(context.Background()); err != nil {
			t.Fatalf("drain iter %d failed: %v", iter, err)
		}
		p, _ := store.PendingCount(context.Background())
		if p == 0 {
			break
		}
	}
	pending, _ = store.PendingCount(context.Background())
	if pending != 0 {
		t.Fatalf("expected 0 pending after recovery, got %d", pending)
	}

	// 6. Re-inserting an already-delivered event_id (simulating crash between receipt and DB commit)
	// MUST be deduplicated without creating a second SIEM delivery!
	store.add(expected[0])
	now = now.Add(time.Second)
	if _, err := shipper.ShipOnce(context.Background()); err != nil {
		t.Fatalf("dedup ship failed: %v", err)
	}
	if sink.receivedByID[expected[0].EventID] != 1 {
		t.Fatalf("expected deduplication to keep sink count=1, got %d", sink.receivedByID[expected[0].EventID])
	}

	// 7. Verify unbroken per-tenant_account_id continuity across acc_alpha and acc_beta.
	report := VerifyContinuity(expected, sink.received)
	if !report.AllContinuous {
		t.Fatalf("expected AllContinuous=true, got %+v", report)
	}
	if report.Accounts["acc_alpha"].ExpectedCount != 4 || report.Accounts["acc_alpha"].DeliveredCount != 4 ||
		report.Accounts["acc_beta"].ExpectedCount != 4 || report.Accounts["acc_beta"].DeliveredCount != 4 {
		t.Fatalf("unexpected per-account counts: %+v", report.Accounts)
	}
}

func TestShipper_BlocksSecretAndJWTLeakage(t *testing.T) {
	now := time.Now().UTC()
	store := newMemoryOutboxStore()
	sink := newFaultSIEMSink()

	shipper, err := NewShipper(ShipperConfig{
		Store: store,
		Sink:  sink,
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	leaks := []Record{
		{
			EventID:         "evt_0000000000000000000901",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc_1",
			Payload:         map[string]any{"subject_token": "something"},
			NextAttemptAt:   now,
		},
		{
			EventID:         "evt_0000000000000000000902",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc_1",
			Payload:         map[string]any{"note": "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ3b3JrbG9hZCJ9.c2lnbmF0dXJlMTIz"},
			NextAttemptAt:   now,
		},
		{
			EventID:         "evt_0000000000000000000903",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc_1",
			Payload:         map[string]any{"pem": "-----BEGIN PRIVATE KEY-----\nMIGH..."},
			NextAttemptAt:   now,
		},
		{
			EventID:         "evt_0000000000000000000904",
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: "acc_1",
			Payload:         map[string]any{"hdr": "Bearer supersecret"},
			NextAttemptAt:   now,
		},
	}
	for _, r := range leaks {
		store.add(r)
	}

	n, err := shipper.ShipOnce(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("expected 0 leaked records shipped, got n=%d err=%v", n, err)
	}
	if len(sink.received) != 0 {
		t.Fatalf("SIEM sink unexpectedly received %d secret-bearing records", len(sink.received))
	}
	if st := shipper.Stats(); st.SecretsBlocked != 4 {
		t.Fatalf("expected SecretsBlocked=4, got %+v", st)
	}
}
