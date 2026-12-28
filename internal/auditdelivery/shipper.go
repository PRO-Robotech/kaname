// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package auditdelivery implements verifiable E05 delivery of kaname.audit_outbox
// records to a SIEM sink with per-event_id receipts, backoff retries,
// deduplication, per-tenant_account_id continuity checks, emergency revocation
// capacity reservation, and secret-material leak guards (ADR-0004, kaname#1199).
package auditdelivery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ErrSecretMaterialDetected is returned when an audit record payload contains
// forbidden secret keys, compact JWTs, bearer tokens, or private key PEM blocks.
var ErrSecretMaterialDetected = errors.New("auditdelivery: forbidden secret or JWT material detected in audit payload")

// ErrOutboxReserveExhausted is returned when non-emergency events attempt to
// consume the capacity reserved for emergency revocation audit records.
var ErrOutboxReserveExhausted = errors.New("auditdelivery: outbox capacity reserved for emergency revocation events")

// Record is one durable audit_outbox row ready for SIEM delivery.
type Record struct {
	EventID         string
	EventType       string
	TenantAccountID string
	Payload         map[string]any
	Attempts        int
	CreatedAt       time.Time
	NextAttemptAt   time.Time
}

// DeliveryReceipt is the durable per-event_id acknowledgment returned by an
// external SIEM sink after fsync/persistence (ADR-0009, kaname#1199).
type DeliveryReceipt struct {
	Sink           string    `json:"sink"`
	Stream         string    `json:"stream"`
	ReceiptID      string    `json:"receipt_id"`
	ChecksumSHA256 string    `json:"checksum_sha256"`
	AcknowledgedAt time.Time `json:"acknowledged_at"`
}

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate checks that all durable receipt fields are present and well-formed.
func (r DeliveryReceipt) Validate() error {
	if strings.TrimSpace(r.Sink) == "" {
		return errors.New("missing_receipt_sink")
	}
	if strings.TrimSpace(r.Stream) == "" {
		return errors.New("missing_receipt_stream")
	}
	if strings.TrimSpace(r.ReceiptID) == "" {
		return errors.New("missing_receipt_id")
	}
	if !sha256HexRE.MatchString(strings.TrimSpace(r.ChecksumSHA256)) {
		return errors.New("invalid_receipt_checksum")
	}
	if r.AcknowledgedAt.IsZero() {
		return errors.New("invalid_receipt_timestamp")
	}
	return nil
}

type canonicalAuditEvent struct {
	EventID         string         `json:"event_id"`
	EventType       string         `json:"event_type"`
	TenantAccountID string         `json:"tenant_account_id"`
	CreatedAt       string         `json:"created_at"`
	Payload         map[string]any `json:"payload"`
}

func formatRecordCreatedAt(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339Nano)
}

// ComputeEventChecksumSHA256 returns the deterministic lowercase SHA-256 hex
// digest over the canonical JSON representation of a committed audit Record.
func ComputeEventChecksumSHA256(rec Record) (string, error) {
	return ComputeEventFieldsChecksumSHA256(
		rec.EventID,
		rec.EventType,
		rec.TenantAccountID,
		formatRecordCreatedAt(rec.CreatedAt),
		rec.Payload,
	)
}

// ComputeEventFieldsChecksumSHA256 computes the canonical lowercase SHA-256 hex
// digest from individual wire event fields so both shipper and SIEM sink derive
// identical checksums from the persisted record content.
func ComputeEventFieldsChecksumSHA256(eventID, eventType, tenantAccountID, createdAt string, payload map[string]any) (string, error) {
	normalizedPayload := payload
	if normalizedPayload == nil {
		normalizedPayload = map[string]any{}
	}
	raw, err := json.Marshal(canonicalAuditEvent{
		EventID:         eventID,
		EventType:       eventType,
		TenantAccountID: tenantAccountID,
		CreatedAt:       createdAt,
		Payload:         normalizedPayload,
	})
	if err != nil {
		return "", fmt.Errorf("auditdelivery: marshal canonical audit event: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// BatchReceipt reports per-event_id SIEM delivery outcomes for one batch.
// Only event IDs explicitly present in Acknowledged with a valid durable
// DeliveryReceipt matching the record's SHA-256 checksum are marked sent.
type BatchReceipt struct {
	Acknowledged map[string]DeliveryReceipt
	Rejected     map[string]string
}

// Sink is the downstream SIEM receiver port returning per-event_id receipts.
type Sink interface {
	DeliverBatch(ctx context.Context, records []Record) (BatchReceipt, error)
}

// OutboxStore abstracts durable kaname.audit_outbox reads and status transitions.
type OutboxStore interface {
	ClaimPending(ctx context.Context, now time.Time, limit int, emergencyOnly bool) ([]Record, error)
	MarkDelivered(ctx context.Context, acked map[string]DeliveryReceipt) error
	MarkRetry(ctx context.Context, eventID string, nextAttempt time.Time, lastError string) error
	PendingCount(ctx context.Context) (int64, error)
}

// AuthoritativeClock is an optional interface implemented by database-backed
// OutboxStore implementations so Shipper aligns due checks and retry backoff to
// PostgreSQL clock_timestamp() instead of local host clocks (ADR-0006).
type AuthoritativeClock interface {
	Now(ctx context.Context) (time.Time, error)
}

// ShipperConfig configures the E05 audit outbox shipper.
type ShipperConfig struct {
	Store            OutboxStore
	Sink             Sink
	BatchSize        int
	BaseBackoff      time.Duration
	MaxBackoff       time.Duration
	MaxOutboxDepth   int64
	EmergencyReserve int64
	Clock            func() time.Time
	Logger           *slog.Logger
}

// ShipperStats exposes non-secret E05 delivery counters.
type ShipperStats struct {
	Delivered      uint64
	Retried        uint64
	DuplicatesSkip uint64
	SecretsBlocked uint64
	SinkErrors     uint64
}

// Shipper drains pending audit_outbox records to a Sink with receipt-backed
// durability, backoff retry, secret-leak refusal, and revocation prioritization.
type Shipper struct {
	store            OutboxStore
	sink             Sink
	batchSize        int
	baseBackoff      time.Duration
	maxBackoff       time.Duration
	maxOutboxDepth   int64
	emergencyReserve int64
	clock            func() time.Time
	customClock      bool
	logger           *slog.Logger

	mu             sync.Mutex
	deliveredIDs   map[string]DeliveryReceipt
	deliveredCount uint64
	retriedCount   uint64
	dupSkipCount   uint64
	secretsBlocked uint64
	sinkErrors     uint64
}

const defaultMaxDepth = 10000

// NewShipper constructs a verifiable E05 audit outbox shipper.
func NewShipper(cfg ShipperConfig) (*Shipper, error) {
	if cfg.Store == nil {
		return nil, errors.New("auditdelivery: Store is required")
	}
	if cfg.Sink == nil {
		return nil, errors.New("auditdelivery: Sink is required")
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 100
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 500 * time.Millisecond
	}
	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = 30 * time.Second
	}
	maxDepth := cfg.MaxOutboxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	reserve := cfg.EmergencyReserve
	if reserve <= 0 || reserve >= maxDepth {
		reserve = maxDepth / 10
		if reserve < 1 {
			reserve = 1
		}
	}
	clock := cfg.Clock
	customClock := clock != nil
	if clock == nil {
		clock = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Shipper{
		store:            cfg.Store,
		sink:             cfg.Sink,
		batchSize:        batchSize,
		baseBackoff:      baseBackoff,
		maxBackoff:       maxBackoff,
		maxOutboxDepth:   maxDepth,
		emergencyReserve: reserve,
		clock:            clock,
		customClock:      customClock,
		logger:           logger,
		deliveredIDs:     make(map[string]DeliveryReceipt),
	}, nil
}

// IsEmergencyRevocationEvent reports whether eventType belongs to the protected
// emergency revocation audit lane prioritized under SIEM brownout.
func IsEmergencyRevocationEvent(eventType string) bool {
	switch eventType {
	case "iam.workload_federation.binding_revoked",
		"iam.workload_federation.key_revoked",
		"iam.workload_federation.issuer_disabled",
		"iam.workload_federation.issuer_retired",
		"iam.workload_federation.iori_enrollment_revoked",
		"iam.sa_key.revoked",
		"iam.session.revoked",
		"iam.service_account.disabled":
		return true
	default:
		return false
	}
}

// AdmitEnqueue checks whether an event of eventType may be enqueued given the
// current pending outbox depth while preserving EmergencyReserve slots for
// revocation events.
func (s *Shipper) AdmitEnqueue(pendingDepth int64, eventType string) error {
	if pendingDepth >= s.maxOutboxDepth {
		return ErrOutboxReserveExhausted
	}
	if !IsEmergencyRevocationEvent(eventType) && pendingDepth >= s.maxOutboxDepth-s.emergencyReserve {
		return ErrOutboxReserveExhausted
	}
	return nil
}

// ShipOnce claims one batch of pending records, filters out any forbidden
// secret payloads, delivers to the SIEM sink, marks ONLY receipt-acknowledged
// event_ids as sent, and schedules exponential backoff retries for the rest.
func (s *Shipper) ShipOnce(ctx context.Context) (int, error) {
	now := s.clock().UTC()
	if !s.customClock {
		if dbClock, ok := s.store.(AuthoritativeClock); ok {
			dbNow, err := dbClock.Now(ctx)
			if err != nil {
				return 0, fmt.Errorf("auditdelivery: authoritative clock: %w", err)
			}
			now = dbNow.UTC()
		}
	}
	pending, err := s.store.PendingCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("auditdelivery: pending count: %w", err)
	}

	// Under brownout depth, prioritize emergency revocation records first so
	// revocation trails are never starved by routine exchange volume.
	emergencyFirst := pending >= s.maxOutboxDepth-s.emergencyReserve
	records, err := s.store.ClaimPending(ctx, now, s.batchSize, emergencyFirst)
	if err != nil {
		return 0, fmt.Errorf("auditdelivery: claim pending: %w", err)
	}
	if len(records) == 0 && emergencyFirst {
		records, err = s.store.ClaimPending(ctx, now, s.batchSize, false)
		if err != nil {
			return 0, fmt.Errorf("auditdelivery: claim pending fallback: %w", err)
		}
	}
	if len(records) == 0 {
		return 0, nil
	}

	seenInBatch := make(map[string]struct{}, len(records))
	toShip := make([]Record, 0, len(records))
	alreadyAcked := make(map[string]DeliveryReceipt)

	for _, rec := range records {
		if _, dup := seenInBatch[rec.EventID]; dup {
			s.mu.Lock()
			s.dupSkipCount++
			s.mu.Unlock()
			continue
		}
		seenInBatch[rec.EventID] = struct{}{}

		// Idempotent local deduplication if a previously acknowledged event_id
		// resurfaces after a crash between sink receipt and outbox commit.
		s.mu.Lock()
		prevAck, wasAcked := s.deliveredIDs[rec.EventID]
		s.mu.Unlock()
		if wasAcked {
			alreadyAcked[rec.EventID] = prevAck
			s.mu.Lock()
			s.dupSkipCount++
			s.mu.Unlock()
			continue
		}

		if err := ValidatePayloadNoSecrets(rec.Payload); err != nil {
			s.mu.Lock()
			s.secretsBlocked++
			s.mu.Unlock()
			_ = s.store.MarkRetry(ctx, rec.EventID, now.Add(s.maxBackoff), "secret_material_blocked")
			s.logger.Error("auditdelivery blocked record containing forbidden secret material",
				slog.String("event_id", rec.EventID),
				slog.String("event_type", rec.EventType))
			continue
		}
		toShip = append(toShip, rec)
	}

	if len(alreadyAcked) > 0 {
		if err := s.store.MarkDelivered(ctx, alreadyAcked); err != nil {
			return 0, fmt.Errorf("auditdelivery: reconcile already-acked: %w", err)
		}
	}
	if len(toShip) == 0 {
		return len(alreadyAcked), nil
	}

	receipt, sinkErr := s.sink.DeliverBatch(ctx, toShip)
	if sinkErr != nil {
		s.mu.Lock()
		s.sinkErrors++
		s.mu.Unlock()
	}

	acked := make(map[string]DeliveryReceipt, len(receipt.Acknowledged))
	for _, rec := range toShip {
		expectedChecksum, csumErr := ComputeEventChecksumSHA256(rec)
		if csumErr != nil {
			return 0, fmt.Errorf("auditdelivery: compute checksum %s: %w", rec.EventID, csumErr)
		}
		if rcpt, ok := receipt.Acknowledged[rec.EventID]; ok {
			if verr := rcpt.Validate(); verr != nil {
				reason := verr.Error()
				nextAt := now.Add(s.backoffForAttempt(rec.Attempts + 1))
				if rerr := s.store.MarkRetry(ctx, rec.EventID, nextAt, reason); rerr != nil {
					return 0, fmt.Errorf("auditdelivery: mark retry %s: %w", rec.EventID, rerr)
				}
				s.mu.Lock()
				s.retriedCount++
				s.mu.Unlock()
				continue
			}
			if rcpt.ChecksumSHA256 != expectedChecksum {
				nextAt := now.Add(s.backoffForAttempt(rec.Attempts + 1))
				if rerr := s.store.MarkRetry(ctx, rec.EventID, nextAt, "receipt_checksum_mismatch"); rerr != nil {
					return 0, fmt.Errorf("auditdelivery: mark retry %s: %w", rec.EventID, rerr)
				}
				s.mu.Lock()
				s.retriedCount++
				s.mu.Unlock()
				continue
			}
			rcpt.AcknowledgedAt = rcpt.AcknowledgedAt.UTC()
			acked[rec.EventID] = rcpt
			continue
		}
		reason := receipt.Rejected[rec.EventID]
		if reason == "" {
			if sinkErr != nil {
				reason = sinkErr.Error()
			} else {
				reason = "missing_sink_receipt"
			}
		}
		if len(reason) > 256 {
			reason = reason[:256]
		}
		nextAt := now.Add(s.backoffForAttempt(rec.Attempts + 1))
		if rerr := s.store.MarkRetry(ctx, rec.EventID, nextAt, reason); rerr != nil {
			return 0, fmt.Errorf("auditdelivery: mark retry %s: %w", rec.EventID, rerr)
		}
		s.mu.Lock()
		s.retriedCount++
		s.mu.Unlock()
	}

	if len(acked) > 0 {
		if err := s.store.MarkDelivered(ctx, acked); err != nil {
			return 0, fmt.Errorf("auditdelivery: mark delivered: %w", err)
		}
		s.mu.Lock()
		maps.Copy(s.deliveredIDs, acked)
		s.deliveredCount += uint64(len(acked)) // #nosec G115 -- len(acked) > 0 проверено строкой выше
		s.mu.Unlock()
	}

	return len(acked) + len(alreadyAcked), sinkErr
}

// Stats returns point-in-time delivery metrics.
func (s *Shipper) Stats() ShipperStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ShipperStats{
		Delivered:      s.deliveredCount,
		Retried:        s.retriedCount,
		DuplicatesSkip: s.dupSkipCount,
		SecretsBlocked: s.secretsBlocked,
		SinkErrors:     s.sinkErrors,
	}
}

func (s *Shipper) backoffForAttempt(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := s.baseBackoff
	for i := 1; i < attempt && d < s.maxBackoff; i++ {
		d *= 2
	}
	if d > s.maxBackoff {
		d = s.maxBackoff
	}
	return d
}

var (
	forbiddenSecretKeys = map[string]struct{}{
		"authorization":   {},
		"subject_token":   {},
		"access_token":    {},
		"id_token":        {},
		"refresh_token":   {},
		"client_secret":   {},
		"private_key":     {},
		"private_key_pem": {},
		"secret":          {},
		"password":        {},
		"token":           {},
		"cookie":          {},
	}
	jwtCompactRE = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
)

// ValidatePayloadNoSecrets inspects payload recursively and rejects forbidden
// secret field names, compact JWS strings, Bearer credentials, or PEM private keys.
func ValidatePayloadNoSecrets(payload map[string]any) error {
	for k, v := range payload {
		if _, banned := forbiddenSecretKeys[strings.ToLower(strings.TrimSpace(k))]; banned {
			return fmt.Errorf("%w: forbidden key %q", ErrSecretMaterialDetected, k)
		}
		if err := scanValueForSecrets(v); err != nil {
			return err
		}
	}
	return nil
}

func scanValueForSecrets(v any) error {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "PRIVATE KEY-----") {
			return fmt.Errorf("%w: PEM private key material", ErrSecretMaterialDetected)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(x)), "bearer ") {
			return fmt.Errorf("%w: bearer token header value", ErrSecretMaterialDetected)
		}
		if jwtCompactRE.MatchString(x) {
			return fmt.Errorf("%w: compact JWT material", ErrSecretMaterialDetected)
		}
	case map[string]any:
		return ValidatePayloadNoSecrets(x)
	case []any:
		for _, el := range x {
			if err := scanValueForSecrets(el); err != nil {
				return err
			}
		}
	}
	return nil
}

// AccountContinuity reports E05 reconciliation for one tenant_account_id.
type AccountContinuity struct {
	TenantAccountID   string
	ExpectedCount     int
	DeliveredCount    int
	MissingEventIDs   []string
	DuplicateEventIDs []string
	Continuous        bool
}

// ContinuityReport summarizes per-tenant_account_id E05 reconciliation across
// committed audit_outbox rows and SIEM-acknowledged records.
type ContinuityReport struct {
	Accounts       map[string]AccountContinuity
	AllContinuous  bool
	TotalExpected  int
	TotalDelivered int
}

// VerifyContinuity checks zero-loss, zero-duplicate E05 delivery continuity
// grouped independently per tenant_account_id.
func VerifyContinuity(expected, delivered []Record) ContinuityReport {
	report := ContinuityReport{
		Accounts:      make(map[string]AccountContinuity),
		AllContinuous: true,
		TotalExpected: len(expected),
	}

	expByAcc := make(map[string][]string)
	for _, r := range expected {
		expByAcc[r.TenantAccountID] = append(expByAcc[r.TenantAccountID], r.EventID)
	}

	delSeenByAcc := make(map[string]map[string]int)
	for _, r := range delivered {
		m := delSeenByAcc[r.TenantAccountID]
		if m == nil {
			m = make(map[string]int)
			delSeenByAcc[r.TenantAccountID] = m
		}
		m[r.EventID]++
		report.TotalDelivered++
	}

	allAccounts := make(map[string]struct{}, len(expByAcc)+len(delSeenByAcc))
	for acc := range expByAcc {
		allAccounts[acc] = struct{}{}
	}
	for acc := range delSeenByAcc {
		allAccounts[acc] = struct{}{}
	}

	for acc := range allAccounts {
		expIDs := expByAcc[acc]
		delCounts := delSeenByAcc[acc]
		ac := AccountContinuity{
			TenantAccountID: acc,
			ExpectedCount:   len(expIDs),
			DeliveredCount:  len(delCounts),
			Continuous:      true,
		}
		for _, id := range expIDs {
			if delCounts[id] == 0 {
				ac.MissingEventIDs = append(ac.MissingEventIDs, id)
				ac.Continuous = false
			}
		}
		for id, cnt := range delCounts {
			if cnt > 1 {
				ac.DuplicateEventIDs = append(ac.DuplicateEventIDs, id)
				ac.Continuous = false
			}
		}
		if !ac.Continuous {
			report.AllContinuous = false
		}
		report.Accounts[acc] = ac
	}
	return report
}
