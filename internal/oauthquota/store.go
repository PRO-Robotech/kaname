// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package oauthquota stores the OAuth issuing endpoints' shared limits on the
// same PostgreSQL primary as the client and session stores.
package oauthquota

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/failurewindow"
)

const (
	clientExchangeAxis int16 = 1
	authorizeAxis      int16 = 2
	failedProofAxis    int16 = 3
	cleanupBatch             = 512
)

// ErrAdmissionCapacity means a quota check could not enter the local database
// queue. No quota decision or accounting has taken place.
var ErrAdmissionCapacity = errors.New("OAuth quota admission capacity reached")

type Store struct {
	pool    *pgxpool.Pool
	secret  []byte
	timeout time.Duration
	logger  *slog.Logger

	admissionSlots chan struct{}

	mu      sync.Mutex
	writers map[[sha256.Size]byte]*keyWriter
}

type keyWriter struct {
	slot chan struct{}
	refs int
}

// Open checks the additive migration and loads the installation's digest key
// once. Pools, connections, and persisted counters can be replaced without
// changing the digest of a request key.
func Open(ctx context.Context, pool *pgxpool.Pool, timeout time.Duration, logger *slog.Logger) (*Store, error) {
	if pool == nil || timeout <= 0 || logger == nil {
		return nil, errors.New("OAuth quota requires a primary pool, timeout and logger")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var secret []byte
	err := pool.QueryRow(ctx, `
		WITH quota_relations(relation) AS (
			VALUES ('kaname.oauth_quota_pace'::regclass), ('kaname.oauth_quota_failed_proofs'::regclass)
		), quota_privileges(privilege) AS (
			VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE')
		)
		SELECT CASE
			WHEN NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'
			AND NOT EXISTS (
				SELECT FROM quota_relations CROSS JOIN quota_privileges
				WHERE NOT has_table_privilege(relation, privilege)
			)
			AND has_function_privilege('kaname.oauth_quota_pace_v1(smallint,bytea,bigint,uuid)', 'EXECUTE')
			AND has_function_privilege('kaname.oauth_quota_record_proof_v1(bytea,integer,interval)', 'EXECUTE')
			THEN kaname.oauth_quota_key_v1()
		END`).Scan(&secret)
	if err != nil {
		return nil, databaseError(ctx, err)
	}
	if len(secret) != sha256.Size {
		return nil, errors.New("OAuth quota requires writable storage and its digest key")
	}
	// Failed-proof admission and authorize pace precede the HTTP in-flight
	// ceilings. Bound their combined wait for the pool, leaving up to two
	// connections for later request work, including proof records and refunds.
	// Where the pool allows it, two independent keys can make progress.
	poolWidth := int(pool.Config().MaxConns)
	admissionWidth := min(poolWidth, max(2, poolWidth-2))
	return &Store{
		pool: pool, secret: secret, timeout: timeout, logger: logger,
		admissionSlots: make(chan struct{}, admissionWidth),
		writers:        make(map[[sha256.Size]byte]*keyWriter),
	}, nil
}

func (s *Store) acquireAdmission(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.admissionSlots <- struct{}{}:
		return func() { <-s.admissionSlots }, nil
	default:
		return nil, ErrAdmissionCapacity
	}
}

func (s *Store) digest(axis int16, key string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte("kaname/oauth-quota/v1"))
	_, _ = mac.Write([]byte{byte(axis)})
	_, _ = mac.Write([]byte(key))
	var digest [sha256.Size]byte
	mac.Sum(digest[:0])
	return digest
}

// A blocked writer holds at most one connection per key per process. Queue
// subsequent writers for this key outside the pool, under the same deadline.
func (s *Store) acquireWriter(ctx context.Context, key [sha256.Size]byte) (func(), error) {
	s.mu.Lock()
	writer := s.writers[key]
	if writer == nil {
		writer = &keyWriter{slot: make(chan struct{}, 1)}
		s.writers[key] = writer
	}
	writer.refs++
	s.mu.Unlock()

	releaseRef := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		writer.refs--
		if writer.refs == 0 {
			delete(s.writers, key)
		}
	}
	select {
	case writer.slot <- struct{}{}:
		return func() {
			<-writer.slot
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

// Avoid propagating SQL details or connection strings through the HTTP
// handlers and logs. The SQLSTATE distinguishes database failures from timeouts.
func databaseError(ctx context.Context, err error) error {
	if cause := ctx.Err(); cause != nil {
		return fmt.Errorf("OAuth quota database operation: %w", cause)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return fmt.Errorf("OAuth quota database operation failed (SQLSTATE %s)", pgErr.Code)
	}
	return errors.New("OAuth quota database operation failed")
}

type Pace struct {
	store *Store
	axis  int16
	rate  int
}

func (s *Store) ClientPace(rate int) (*Pace, error) {
	return s.pace(clientExchangeAxis, rate)
}

func (s *Store) AuthorizePace(rate int) (*Pace, error) {
	return s.pace(authorizeAxis, rate)
}

func (s *Store) pace(axis int16, rate int) (*Pace, error) {
	if rate <= 0 {
		return nil, errors.New("OAuth quota needs a positive pace per key")
	}
	return &Pace{store: s, axis: axis, rate: rate}, nil
}

func (p *Pace) PerSecond() int { return p.rate }

// ReserveContext spends a token in a single database statement. An
// indeterminate result cannot grant an exchange. The bucket refills even if
// the caller loses a reservation response or stops before refunding it.
func (p *Pace) ReserveContext(ctx context.Context, key string) (func(), time.Duration, bool, error) {
	digest := p.store.digest(p.axis, key)
	op, cancel := context.WithTimeout(ctx, p.store.timeout)
	defer cancel()
	release, err := p.store.acquireWriter(op, digest)
	if err != nil {
		return nil, 0, false, err
	}
	defer release()

	if p.axis == authorizeAxis {
		// Wait for same-key writers outside the admission gate. A blocked
		// source holds a single database slot while other sources proceed.
		releaseAdmission, err := p.store.acquireAdmission(op)
		if err != nil {
			return nil, 0, false, err
		}
		defer releaseAdmission()
	}

	var micros int64
	var generation pgtype.UUID
	err = p.store.pool.QueryRow(op, `
		SELECT wait_micros, generation FROM kaname.oauth_quota_pace_v1($1, $2, $3, NULL)`,
		p.axis, digest[:], int64(p.rate)).Scan(&micros, &generation)
	if err != nil {
		return nil, 0, false, databaseError(op, err)
	}
	if micros > 0 {
		return nil, microDuration(micros), false, nil
	}
	return sync.OnceFunc(func() { p.refund(ctx, digest, generation) }), 0, true, nil
}

func (p *Pace) refund(parent context.Context, digest [sha256.Size]byte, generation pgtype.UUID) {
	// A cancelled exchange still owes its refund. It is bounded separately
	// and is never retried after an uncertain commit.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), p.store.timeout)
	defer cancel()
	release, err := p.store.acquireWriter(ctx, digest)
	if err == nil {
		defer release()
		_, err = p.store.pool.Exec(ctx, "SELECT kaname.oauth_quota_pace_v1($1, $2, $3, $4)",
			p.axis, digest[:], int64(p.rate), generation)
	}
	if err != nil {
		p.store.logger.WarnContext(ctx, "could not refund OAuth exchange quota", "error", databaseError(ctx, err))
	}
}

type FailedProofs struct {
	store  *Store
	limit  int32
	window pgtype.Interval
}

func (s *Store) FailedProofs(limit int, window time.Duration) (*FailedProofs, error) {
	if limit <= 0 || limit > failurewindow.MaxStoredFailures || window <= 0 {
		return nil, errors.New("OAuth quota needs a positive failed-proof window and a supported per-source limit")
	}
	// PostgreSQL timestamps use microseconds. Round up to avoid ending the
	// window early when the declared duration has sub-microsecond precision.
	micros := window.Microseconds()
	if window%time.Microsecond != 0 {
		micros++
	}
	return &FailedProofs{store: s, limit: int32(limit), window: pgtype.Interval{Microseconds: micros, Valid: true}}, nil
}

// AdmitContext reads the latest committed outcomes. An already admitted
// request can report an outcome later, including while the source is blocked.
func (f *FailedProofs) AdmitContext(ctx context.Context, key string) (time.Duration, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, f.store.timeout)
	defer cancel()
	release, err := f.store.acquireAdmission(ctx)
	if err != nil {
		return 0, false, err
	}
	defer release()

	digest := f.store.digest(failedProofAxis, key)
	var micros int64
	err = f.store.pool.QueryRow(ctx, `
		SELECT coalesce((
			SELECT greatest(0, ceil(extract(epoch FROM
				((failures[cardinality(failures) - $2::integer + 1] + $3::interval) - clock_timestamp())) * 1000000))::bigint
			FROM kaname.oauth_quota_failed_proofs
			WHERE key_digest = $1 AND cardinality(failures) >= $2
		), 0)`, digest[:], f.limit, f.window).Scan(&micros)
	if err != nil {
		return 0, false, databaseError(ctx, err)
	}
	return microDuration(micros), micros == 0, nil
}

func (f *FailedProofs) RecordContext(parent context.Context, key string) error {
	// Counting an observed failed proof cannot depend on whether the caller
	// is still waiting for its response.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), f.store.timeout)
	defer cancel()
	digest := f.store.digest(failedProofAxis, key)
	release, err := f.store.acquireWriter(ctx, digest)
	if err != nil {
		return err
	}
	defer release()
	if _, err := f.store.pool.Exec(ctx, "SELECT kaname.oauth_quota_record_proof_v1($1, $2, $3)",
		digest[:], f.limit, f.window); err != nil {
		return databaseError(ctx, err)
	}
	return nil
}

func microDuration(micros int64) time.Duration {
	if micros > math.MaxInt64/int64(time.Microsecond) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(micros) * time.Microsecond
}
