// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/jackc/pgx/v5"
)

func (q *BindingWorkQueue) ClaimReconcileAttempt(ctx context.Context, lease time.Duration) (seed.ReconcileAttempt, error) {
	var a seed.ReconcileAttempt
	err := q.pool.QueryRow(ctx, `WITH next AS MATERIALIZED (
        SELECT o.id,o.object_type,o.object_id,o.event_type FROM kaname.resource_reconcile_outbox o
        WHERE o.sent_at IS NULL AND o.attempt_count<$1 AND kaname.resource_reconcile_is_due_v1(o.id)
        ORDER BY o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED
    ), claimed AS (
        INSERT INTO kaname.resource_reconcile_attempt AS a(event_id,token,holder,lease_until)
        SELECT id,gen_random_uuid(),$2,clock_timestamp()+$3::interval FROM next
        ON CONFLICT(event_id) DO UPDATE SET token=excluded.token,holder=excluded.holder,lease_until=excluded.lease_until
            WHERE (a.lease_until IS NULL OR a.lease_until<=clock_timestamp()) AND a.available_at<=clock_timestamp()
        RETURNING event_id,token,applied
    )
    SELECT n.id,n.object_type,n.object_id,n.event_type,c.token::text,c.applied
      FROM next n JOIN claimed c ON c.event_id=n.id`, reconcile_outbox.MaxAttempts, q.worker, lease).
		Scan(&a.Event.ID, &a.Event.ObjectType, &a.Event.ObjectID, &a.Event.EventType, &a.Token, &a.ObjectApplied)
	if errors.Is(err, pgx.ErrNoRows) {
		return seed.ReconcileAttempt{}, nil
	}
	return a, err
}

func (q *BindingWorkQueue) ClaimExpiryAttempt(ctx context.Context, lease time.Duration) (seed.ReconcileAttempt, error) {
	var a seed.ReconcileAttempt
	err := q.pool.QueryRow(ctx, `WITH next AS MATERIALIZED (
        SELECT b.id FROM kaname.access_bindings b
        WHERE b.status='ACTIVE' AND b.expires_at<=statement_timestamp()
          AND NOT EXISTS(SELECT FROM kaname.binding_expiry_attempt a WHERE a.binding_id=b.id
            AND (a.lease_until>statement_timestamp() OR a.available_at>statement_timestamp()))
        ORDER BY b.expires_at,b.id LIMIT 1 FOR UPDATE OF b SKIP LOCKED
    )
    INSERT INTO kaname.binding_expiry_attempt AS a(binding_id,token,holder,lease_until)
        SELECT id,gen_random_uuid(),$1,clock_timestamp()+$2::interval FROM next
        ON CONFLICT(binding_id) DO UPDATE SET token=excluded.token,holder=excluded.holder,lease_until=excluded.lease_until
            WHERE (a.lease_until IS NULL OR a.lease_until<=clock_timestamp()) AND a.available_at<=clock_timestamp()
        RETURNING binding_id,token::text`, q.worker, lease).Scan(&a.Expiry, &a.Token)
	if errors.Is(err, pgx.ErrNoRows) {
		return seed.ReconcileAttempt{}, nil
	}
	return a, err
}

func (q *BindingWorkQueue) RenewReconcileAttempt(ctx context.Context, a seed.ReconcileAttempt, lease time.Duration) (bool, error) {
	query := `WITH owned AS MATERIALIZED (
            SELECT lease_until FROM kaname.resource_reconcile_attempt WHERE event_id=$1 AND token=$2::uuid FOR UPDATE)
        UPDATE kaname.resource_reconcile_attempt SET lease_until=clock_timestamp()+$3::interval
        WHERE event_id=$1 AND token=$2::uuid AND (SELECT lease_until FROM owned)>clock_timestamp()`
	var id any = a.Event.ID
	if a.Expiry != "" {
		query = `WITH owned AS MATERIALIZED (
                SELECT lease_until FROM kaname.binding_expiry_attempt WHERE binding_id=$1 AND token=$2::uuid FOR UPDATE)
            UPDATE kaname.binding_expiry_attempt SET lease_until=clock_timestamp()+$3::interval
            WHERE binding_id=$1 AND token=$2::uuid AND (SELECT lease_until FROM owned)>clock_timestamp()`
		id = string(a.Expiry)
	}
	tag, err := q.pool.Exec(ctx, query, id, a.Token, lease)
	return tag.RowsAffected() == 1, err
}

// Acquire a lease row only after all IAM writes. Read time again after a
// possible wait for the renewal statement. No queue operation waits on IAM.
func eventAttemptFence(ctx context.Context, tx pgx.Tx, a seed.ReconcileAttempt, applied bool) error {
	ctx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	tag, err := tx.Exec(ctx, `SELECT 1 FROM kaname.resource_reconcile_attempt
        WHERE event_id=$1 AND token=$2::uuid FOR UPDATE`, a.Event.ID, a.Token)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return seed.ErrReconcileAttemptLost
	}
	tag, err = tx.Exec(ctx, `UPDATE kaname.resource_reconcile_attempt a SET applied=applied OR $3
        WHERE event_id=$1 AND token=$2::uuid AND lease_until>clock_timestamp() AND NOT (applied AND $3)
        AND EXISTS(SELECT FROM kaname.resource_reconcile_outbox o WHERE o.id=a.event_id AND o.sent_at IS NULL
            AND (o.object_type,o.object_id,o.event_type)=($4,$5,$6))`,
		a.Event.ID, a.Token, applied, a.Event.ObjectType, a.Event.ObjectID, a.Event.EventType)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return seed.ErrReconcileAttemptLost
	}
	return nil
}

func guardLegacyAttempt(ctx context.Context, tx pgx.Tx, binding domain.AccessBindingID, deferred bool) error {
	a, ok := seed.ReconcileAttemptFromContext(ctx)
	if !ok {
		return nil
	}
	if a.Expiry != "" {
		return guardExpiryAttempt(ctx, tx, binding)
	}
	return eventAttemptFence(ctx, tx, a, !deferred)
}

func guardObjectAttempt(ctx context.Context, tx pgx.Tx, typ, id string, complete bool) error {
	a, ok := seed.ReconcileAttemptFromContext(ctx)
	if !ok {
		return nil
	}
	if a.Expiry != "" || a.Event.ObjectType != typ || a.Event.ObjectID != id || a.ObjectApplied {
		return seed.ErrReconcileAttemptLost
	}
	return eventAttemptFence(ctx, tx, a, complete)
}

// The closed, read-only RR census in emptySnapshot is the linearization
// point for absence. There is no IAM mutation to commit. A later producer
// must publish its own event with its changes. Record only this delivery,
// on the same connection after RR has ended, without consuming that event.
func recordEmptyObjectAttempt(ctx context.Context, conn *pgx.Conn, typ, id string) error {
	if _, queued := seed.ReconcileAttemptFromContext(ctx); !queued || ctx.Err() != nil {
		return ctx.Err()
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		return guardObjectAttempt(ctx, tx, typ, id, true)
	})
}

func guardExpiryAttempt(ctx context.Context, tx pgx.Tx, id domain.AccessBindingID) error {
	a, ok := seed.ReconcileAttemptFromContext(ctx)
	if !ok {
		return nil
	}
	if a.Expiry == "" || a.Expiry != id {
		return seed.ErrReconcileAttemptLost
	}
	ctx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	tag, err := tx.Exec(ctx, `SELECT 1 FROM kaname.binding_expiry_attempt
        WHERE binding_id=$1 AND token=$2::uuid FOR UPDATE`, string(id), a.Token)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return seed.ErrReconcileAttemptLost
	}
	tag, err = tx.Exec(ctx, `SELECT 1 FROM kaname.binding_expiry_attempt
        WHERE binding_id=$1 AND token=$2::uuid AND lease_until>clock_timestamp()`, string(id), a.Token)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return seed.ErrReconcileAttemptLost
	}
	return nil
}

func (q *BindingWorkQueue) FinishReconcileAttempt(ctx context.Context, a seed.ReconcileAttempt, cause error, pending bool) (int, error) {
	if a.Expiry != "" {
		return q.finishExpiry(ctx, a, cause)
	}
	var attempts int
	err := pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		// Use the same order as the claim. The two-step check prevents
		// expiry while waiting from turning into a successful ACK.
		tag, err := tx.Exec(ctx, `SELECT 1 FROM kaname.resource_reconcile_outbox
            WHERE id=$1 AND sent_at IS NULL AND (object_type,object_id,event_type)=($2,$3,$4) FOR UPDATE`,
			a.Event.ID, a.Event.ObjectType, a.Event.ObjectID, a.Event.EventType)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return seed.ErrReconcileAttemptLost
		}
		var applied bool
		err = tx.QueryRow(ctx, `SELECT applied FROM kaname.resource_reconcile_attempt
            WHERE event_id=$1 AND token=$2::uuid FOR UPDATE`, a.Event.ID, a.Token).Scan(&applied)
		if errors.Is(err, pgx.ErrNoRows) {
			return seed.ErrReconcileAttemptLost
		}
		if err != nil {
			return err
		}
		if applied && a.Event.ObjectType == "iam.accessBinding" && a.Event.EventType == reconcile_outbox.EventUpsert {
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.binding_reconcile_event
                WHERE event_id=$1 AND binding_id=$2 AND generation IS NOT NULL)`, a.Event.ID, a.Event.ObjectID).Scan(&applied)
			if err != nil {
				return err
			}
		}
		if applied {
			tag, err = tx.Exec(ctx, `DELETE FROM kaname.resource_reconcile_attempt
                WHERE event_id=$1 AND token=$2::uuid AND lease_until>clock_timestamp()`, a.Event.ID, a.Token)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return seed.ErrReconcileAttemptLost
			}
			return reconcile_outbox.MarkSentTx(ctx, tx, a.Event.ID)
		}
		if cause == nil {
			return errors.New("reconcile event has no committed application receipt")
		}
		tag, err = tx.Exec(ctx, `UPDATE kaname.resource_reconcile_attempt a SET token=NULL,holder=NULL,lease_until=NULL,
              available_at=clock_timestamp()+make_interval(secs=>CASE WHEN $3 THEN 5 ELSE least(30,1<<least(5,
                (SELECT attempt_count FROM kaname.resource_reconcile_outbox o WHERE o.id=a.event_id))) END)
            WHERE event_id=$1 AND token=$2::uuid AND lease_until>clock_timestamp()`, a.Event.ID, a.Token, pending)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return seed.ErrReconcileAttemptLost
		}
		if pending {
			return reconcile_outbox.DeferPending(ctx, tx, a.Event.ID)
		}
		attempts, err = reconcile_outbox.RecordFailure(ctx, tx, a.Event.ID, cause.Error())
		return err
	})
	return attempts, err
}

func (q *BindingWorkQueue) finishExpiry(ctx context.Context, a seed.ReconcileAttempt, cause error) (int, error) {
	var failures int
	// A successful expiry is itself the durable receipt. It also covers
	// concurrent deletion, manual revocation or extension of the term.
	err := pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		if err := guardExpiryAttempt(seed.WithReconcileAttempt(ctx, a), tx, a.Expiry); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM kaname.binding_expiry_attempt a WHERE binding_id=$1 AND token=$2::uuid
            AND NOT EXISTS(SELECT FROM kaname.access_bindings b WHERE b.id=a.binding_id AND b.status='ACTIVE'
                AND b.expires_at<=statement_timestamp())`, string(a.Expiry), a.Token)
		if err != nil || tag.RowsAffected() == 1 {
			return err
		}
		if cause == nil {
			return errors.New("expiry returned without committing withdrawal")
		}
		return tx.QueryRow(ctx, `UPDATE kaname.binding_expiry_attempt SET token=NULL,holder=NULL,lease_until=NULL,
            available_at=clock_timestamp()+make_interval(secs=>least(30,1<<least(5,failures))),failures=failures+1
            WHERE binding_id=$1 AND token=$2::uuid AND lease_until>clock_timestamp() RETURNING failures`,
			string(a.Expiry), a.Token).Scan(&failures)
	})
	return failures, err
}
