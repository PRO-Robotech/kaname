// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

var _ humansession.RecoveryQueue = (*HumanSessionRepo)(nil)

// This per-request equality witness is never a credential. Check the actual
// owner and eligibility under the user lock before calling the issuer.
func recoveryAddressWitness(salt []byte, target humansession.RecoveryTarget) []byte {
	user := target.User
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(user.ID))
	h.Write([]byte{0})
	h.Write([]byte(user.CreatedAt.UTC().Format(time.RFC3339Nano)))
	h.Write([]byte{0})
	h.Write([]byte(user.Email))
	// The initial generation retains the original witness across the
	// additive migration. A completed address change never returns to it.
	if target.AddressGeneration != "" {
		h.Write([]byte{0})
		h.Write([]byte(target.AddressGeneration))
	}
	return h.Sum(nil)
}

// PublishRecovery gives every admitted address the same bounded transaction.
// The lock orders commits with sequence allocation for the same address. It
// is never taken by a consumer, so a slow user write cannot block the reply.
// An absent/ineligible recipient has a NULL user_id and cannot be looked up
// later. No code, request address or external call is needed for admission.
func (r *HumanSessionRepo) PublishRecovery(ctx context.Context, address string, target humansession.RecoveryTarget, ttl time.Duration) error {
	// Wait outside the pool for this process's writer. A different key can
	// still make progress while the database orders this one across pods.
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	release, err := r.recoveryWriters.Acquire(ctx, sha256.Sum256([]byte(address)))
	if err != nil {
		return err
	}
	defer release()
	select {
	case r.recoverySlots <- struct{}{}:
		defer func() { <-r.recoverySlots }()
	default:
		return errors.New("recovery admission capacity reached")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	var batch pgx.Batch
	batch.Queue("SET LOCAL lock_timeout='100ms'")
	batch.Queue(`SELECT pg_catalog.pg_advisory_xact_lock(
	    pg_catalog.hashtextextended('kaname.recovery_dispatch:' || $1::text, 0))`, address)
	batch.Queue(`INSERT INTO kaname.recovery_dispatch
		(user_id,salt,address_witness,requested_at,expires_at,available_at)
		SELECT NULLIF($1::text,''),$2,$3,t,t+$4::interval,t FROM (SELECT clock_timestamp() AS t) AS admission`,
		string(target.User.ID), salt, recoveryAddressWitness(salt, target), ttl)
	// One implicit transaction. Even a lost response to its commit leaves a
	// complete item which any replica can process.
	return r.pool.SendBatch(ctx, &batch).Close()
}

type recoveryItem struct {
	id              int64
	person          string
	salt, witness   []byte
	start, deadline time.Time
}

const nextRecoveryItem = `SELECT id,coalesce(user_id,''),salt,address_witness,requested_at,expires_at
    FROM kaname.recovery_dispatch q
    WHERE q.available_at <= statement_timestamp()
      AND (q.user_id IS NULL OR q.expires_at<=statement_timestamp() OR NOT EXISTS (
          SELECT FROM kaname.recovery_dispatch older
           WHERE older.user_id=q.user_id AND older.id<q.id AND older.expires_at>statement_timestamp()))
    ORDER BY q.available_at,q.id LIMIT 1 FOR UPDATE OF q SKIP LOCKED`

func (r *HumanSessionRepo) ConsumeRecovery(ctx context.Context, issue humansession.RecoveryIssue) (_ bool, _ humansession.RecoveryRequestOutcome, err error) {
	var issueErr error
	defer func() {
		if !recoveryPollCanceled(ctx, err) {
			return
		}
		// Preserve the issuance error when cancellation interrupts retry
		// scheduling.
		if issueErr != nil && !recoveryPollCanceled(ctx, issueErr) {
			err = issueErr
		} else if !errors.Is(err, context.Canceled) {
			err = errors.Join(context.Canceled, err)
		}
	}()
	tx, err := r.pool.BeginTx(ctx, ceremonyWriterTx())
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var item recoveryItem
	err = tx.QueryRow(ctx, nextRecoveryItem).Scan(&item.id, &item.person, &item.salt, &item.witness, &item.start, &item.deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}

	var outcome humansession.RecoveryRequestOutcome
	if item.person != "" {
		// The savepoint prevents pacing, drift or a failed insert from
		// superseding a still usable code without replacing it.
		err = pgx.BeginFunc(ctx, tx, func(attempt pgx.Tx) error {
			return item.deliver(ctx, attempt, issue)
		})
		switch {
		case err == nil:
			outcome = humansession.RecoveryRequestQueued
		case errors.Is(err, humansession.ErrLetterWindowFull):
			outcome = humansession.RecoveryRequestRecipientPaced
		case errors.Is(err, humansession.ErrRecoveryDispatchExpired):
			outcome = humansession.RecoveryRequestExpired
		case errors.Is(err, humansession.ErrRecoveryAddressMoved):
			outcome = humansession.RecoveryRequestNoRow
		default:
			if ctx.Err() == context.Canceled {
				return false, "", err
			}
			issueErr = err
			if _, updateErr := tx.Exec(ctx, `UPDATE kaname.recovery_dispatch
			    SET failures=failures+1,
			        available_at=least(expires_at,clock_timestamp()+make_interval(secs=>1<<least(failures,5)))
			    WHERE id=$1`, item.id); updateErr != nil {
				return false, "", updateErr
			}
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return false, "", commitErr
			}
			// Retry is durably postponed. Other keys must not wait for it.
			return true, humansession.RecoveryRequestStoreFailed, nil
		}
	}
	if outcome != humansession.RecoveryRequestQueued {
		if err := item.remove(ctx, tx); err != nil {
			return false, "", err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, "", err
	}
	return true, outcome, nil
}

func recoveryPollCanceled(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != context.Canceled {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	// The production pool sends a PostgreSQL CancelRequest for this
	// context. SQLSTATE 57014 also covers server-side statement timeouts.
	var serverErr *pgconn.PgError
	return errors.As(err, &serverErr) && serverErr.Code == "57014" &&
		serverErr.Message == "canceling statement due to user request"
}

func (item recoveryItem) remove(ctx context.Context, tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, `DELETE FROM kaname.recovery_dispatch WHERE id=$1`, item.id)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("recovery request was not removed")
	}
	return err
}

func (item recoveryItem) deliver(ctx context.Context, tx pgx.Tx, issue humansession.RecoveryIssue) error {
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
		return err
	}
	var expired bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()>=$1`, item.deadline).Scan(&expired); err != nil {
		return err
	}
	if expired {
		return humansession.ErrRecoveryDispatchExpired
	}
	if _, err := tx.Exec(ctx, lockPersonForSessionSetSQL, item.person); err != nil {
		return err
	}
	var address domain.Email
	if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id=$1`, item.person).Scan(&address); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return humansession.ErrRecoveryAddressMoved
		}
		return err
	}
	target, err := recoveryTargetRow(ctx, tx, address)
	if errors.Is(err, pgx.ErrNoRows) {
		return humansession.ErrRecoveryAddressMoved
	}
	if err != nil {
		return err
	}
	if string(target.User.ID) != item.person || !bytes.Equal(item.witness, recoveryAddressWitness(item.salt, target)) {
		return humansession.ErrRecoveryAddressMoved
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if err := issue(ctx, recoveryIssuer{tx: tx}, target, item.start, item.deadline, now); err != nil {
		return err
	}
	if err := item.remove(ctx, tx); err != nil {
		return err
	}
	// Flush deferred triggers, including those on the removal itself, while
	// the savepoint can still restore the previous code and recipient window.
	if _, err := tx.Exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE"); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()>=$1`, item.deadline).Scan(&expired); err != nil {
		return err
	}
	if expired {
		return humansession.ErrRecoveryDispatchExpired
	}
	return nil
}
