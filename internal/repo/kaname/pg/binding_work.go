// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Only a fresh claim token identifies the owner. The pod name is diagnostic.
type BindingWorkQueue struct {
	pool    *pgxpool.Pool
	worker  string
	release string
}

func NewBindingWorkQueue(pool *pgxpool.Pool, worker string) *BindingWorkQueue {
	return &BindingWorkQueue{pool: pool, worker: worker}
}

// ForRelease lets a product replica reuse the recent, witnessed startup of
// another instance of the same build. A caller without a build stamp still
// requests an explicit fresh startup pass.
func (q BindingWorkQueue) ForRelease(revision string) *BindingWorkQueue {
	q.release = revision
	return &q
}

var _ seed.BindingWork = (*BindingWorkQueue)(nil)

// A new generation can join pending work during a cooldown. Retain the time
// set by the failed acknowledgement, including its place in the ready queue
// once that time has passed. A new request after completion must not
// inherit an old deadline and jump ahead of an already waiting job.
const bindingEnqueueAvailableAt = `CASE WHEN w.completed=w.requested THEN statement_timestamp()
        WHEN w.failures>0 THEN w.available_at ELSE least(w.available_at,statement_timestamp()) END`

func (q *BindingWorkQueue) RequestBinding(ctx context.Context, id domain.AccessBindingID, event int64) error {
	// Event IDs are allocated before commit. Even a smaller ID may be new,
	// while the same event may arrive again after a different one.
	return pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		accepted, err := tx.Exec(ctx, `INSERT INTO kaname.binding_reconcile_event(binding_id,event_id)
		    VALUES ($1,$2) ON CONFLICT DO NOTHING`, string(id), event)
		if err != nil || accepted.RowsAffected() == 0 {
			return err
		}
		var generation int64
		err = tx.QueryRow(ctx, `INSERT INTO kaname.binding_reconcile_work AS w (binding_id,last_event)
      VALUES ($1,$2)
      ON CONFLICT(binding_id) DO UPDATE SET
        requested=w.requested+1,last_event=excluded.last_event,
        queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
        available_at=`+bindingEnqueueAvailableAt+`
      RETURNING requested`, string(id), event).Scan(&generation)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE kaname.binding_reconcile_event SET generation=$3
		    WHERE binding_id=$1 AND event_id=$2`, string(id), event, generation)
		if err != nil {
			return err
		}
		if attempt, ok := seed.ReconcileAttemptFromContext(ctx); ok {
			if attempt.Event.ID != event || attempt.Event.ObjectType != "iam.accessBinding" ||
				attempt.Event.ObjectID != string(id) || attempt.Event.EventType != "mirror.upsert" {
				return seed.ErrReconcileAttemptLost
			}
			return eventAttemptFence(ctx, tx, attempt, false)
		}
		return nil
	})
}

func (q *BindingWorkQueue) ScheduleSelectors(ctx context.Context, interval time.Duration) error {
	// Only the caller advancing the schedule enumerates selectors. A tick
	// never invalidates a running snapshot. Actual mutations go through the
	// outbox and advance the requested generation.
	return pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE kaname.binding_reconcile_schedule SET started_at=statement_timestamp()
          WHERE kind='sweep' AND (started_at IS NULL OR started_at <= statement_timestamp()-$1::interval)`, interval-interval/20)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO kaname.binding_reconcile_work AS w(binding_id)
            SELECT b.id FROM kaname.access_bindings b WHERE b.status='ACTIVE'
               AND EXISTS(SELECT FROM kaname.role_rule_selectors r WHERE r.role_id=b.role_id)
            UNION
            SELECT e.binding_id FROM kaname.binding_reconcile_event e
              JOIN kaname.binding_reconcile_work pending ON pending.binding_id=e.binding_id
              WHERE NOT e.reconciled AND e.generation<=pending.completed
            ORDER BY 1
            ON CONFLICT(binding_id) DO UPDATE SET requested=w.requested+1,
                queued_at=statement_timestamp(),available_at=statement_timestamp()
            WHERE w.completed=w.requested`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM kaname.binding_reconcile_work w
            WHERE w.completed=w.requested AND w.queued_at<statement_timestamp()-interval '1 day'
            AND NOT EXISTS(SELECT FROM kaname.access_bindings b WHERE b.id=w.binding_id AND b.status='ACTIVE')
            AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_completion a WHERE a.binding_id=w.binding_id)
            AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_event e WHERE e.binding_id=w.binding_id)
            AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_schedule s WHERE s.pass_id=w.pass_id AND s.finished_at IS NULL)`)
		if err != nil {
			return err
		}
		return pruneBindingHistory(ctx, tx)
	})
}

// Bound cleanup per schedule. Keep every active pass, every outstanding
// delivery and every member of the most recently published census.
func pruneBindingHistory(ctx context.Context, tx pgx.Tx) error {
	// The scheduler already owns the sweep row. Observation rows are
	// immutable, so deleting a bounded batch needs no UPDATE privilege.
	for _, cleanup := range []string{
		`DELETE FROM kaname.binding_reconcile_observation WHERE ctid IN (
		    SELECT ctid FROM kaname.binding_reconcile_observation
		    WHERE finished_at<statement_timestamp()-interval '2 hours'
		    ORDER BY finished_at LIMIT 4096)`,
		`DELETE FROM kaname.binding_expiry_attempt WHERE ctid IN (
		    SELECT a.ctid FROM kaname.binding_expiry_attempt a
		    WHERE (a.lease_until IS NULL OR a.lease_until<=statement_timestamp())
		      AND NOT EXISTS(SELECT FROM kaname.access_bindings b WHERE b.id=a.binding_id
		                     AND b.status='ACTIVE' AND b.expires_at<=statement_timestamp())
		    ORDER BY available_at,binding_id LIMIT 512 FOR UPDATE OF a SKIP LOCKED)`,
		`DELETE FROM kaname.binding_reconcile_event WHERE ctid IN (
		    SELECT e.ctid FROM kaname.binding_reconcile_event e
		    WHERE reconciled AND created_at<statement_timestamp()-interval '1 day'
		      AND NOT EXISTS(SELECT FROM kaname.resource_reconcile_outbox o WHERE o.id=e.event_id)
		    ORDER BY created_at LIMIT 512 FOR UPDATE OF e SKIP LOCKED)`,
		`DELETE FROM kaname.binding_reconcile_census WHERE ctid IN (
		    SELECT c.ctid FROM kaname.binding_reconcile_census c
		    WHERE c.finished_at<statement_timestamp()-interval '1 day'
		      AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_schedule s WHERE s.pass_id=c.pass_id)
		      AND EXISTS(SELECT FROM kaname.binding_reconcile_report r WHERE r.pass_id=c.pass_id
		                 AND r.finished_at<statement_timestamp()-interval '1 day')
		    ORDER BY c.finished_at LIMIT 512 FOR UPDATE OF c SKIP LOCKED)`,
		`DELETE FROM kaname.binding_reconcile_report WHERE ctid IN (
		    SELECT r.ctid FROM kaname.binding_reconcile_report r
		    WHERE finished_at<statement_timestamp()-interval '1 day'
		      AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_schedule s WHERE s.pass_id=r.pass_id)
		      AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_census c WHERE c.pass_id=r.pass_id)
		    ORDER BY finished_at LIMIT 512 FOR UPDATE OF r SKIP LOCKED)`,
		`DELETE FROM kaname.binding_reconcile_completion WHERE ctid IN (
		    SELECT a.ctid FROM kaname.binding_reconcile_completion a
		    WHERE a.completed_at<statement_timestamp()-interval '1 day'
		      AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_census c
		                     WHERE c.binding_id=a.binding_id AND c.observed_generation=a.generation)
		    ORDER BY a.completed_at LIMIT 512 FOR UPDATE OF a SKIP LOCKED)`,
	} {
		if _, err := tx.Exec(ctx, cleanup); err != nil {
			return err
		}
	}
	return nil
}

// Non-anchor and nested group selectors read a ledger that even a local
// group publication can invalidate. Prefer separate turns for those jobs.
// This is a scheduling hint. It does not prove that the snapshot can be
// reused. The authority writer still validates the actual dependencies.
const bindingGroupScopeSQL = `SELECT bool_or(s.arm<>'anchor' OR s.container_type IS NOT NULL) AS wide
    FROM kaname.access_bindings b
    JOIN kaname.role_rule_selectors s ON s.role_id=b.role_id
    WHERE b.id=w.binding_id AND b.status='ACTIVE'
      AND (w.lease_generation IS NULL OR w.applied_generation IS DISTINCT FROM w.lease_generation)
    HAVING bool_or(s.object_types @> ARRAY['iam.group']::text[])
        OR EXISTS (SELECT FROM kaname.access_binding_target_members m
                    WHERE m.binding_id=w.binding_id AND m.object_type='iam.group')`

// Lock only the oldest *unlocked* runnable row before consulting selectors.
// An uncommitted enqueue cannot block the next account. A busy census
// yields to jobs outside the group ledger, including receipt recovery.
// Both queries keep the original due index and skip locked queue rows.
const bindingDueSQL = `SELECT w.* FROM kaname.binding_reconcile_work w
    WHERE w.completed<w.requested AND w.available_at<=statement_timestamp()
      AND (w.lease_until IS NULL OR w.lease_until<=statement_timestamp())`
const bindingDueOrderSQL = ` ORDER BY w.available_at,w.queued_at,w.binding_id
    LIMIT 1 FOR UPDATE OF w SKIP LOCKED`

const bindingCandidateSQL = `WITH head AS MATERIALIZED (` + bindingDueSQL + bindingDueOrderSQL + `)
    SELECT w.binding_id,g.wide,CASE
        WHEN g.wide IS NULL THEN true
        WHEN g.wide THEN pg_try_advisory_xact_lock(hashtextextended('kaname.binding_reconcile_work/iam.group',0))
        ELSE pg_try_advisory_xact_lock_shared(hashtextextended('kaname.binding_reconcile_work/iam.group',0))
    END FROM head w LEFT JOIN LATERAL (` + bindingGroupScopeSQL + `) g ON true`

const bindingUnrelatedSQL = `SELECT binding_id FROM (` + bindingDueSQL + `
    AND w.binding_id<>$1 AND (` + bindingGroupScopeSQL + `) IS NULL` + bindingDueOrderSQL + `) other`

// The try-lock covers the handoff only. Read active leases in a new READ
// COMMITTED statement. A published receipt stops competing before its ACK.
// A wide selector looks for any unpublished job using the group ledger.
const bindingActivePeerSQL = `w.completed<w.requested AND w.lease_until>statement_timestamp()
      AND w.applied_generation IS DISTINCT FROM w.lease_generation`

const bindingAnyGroupPeerSQL = `SELECT EXISTS (
    SELECT FROM kaname.binding_reconcile_work w
    WHERE ` + bindingActivePeerSQL + ` AND (` + bindingGroupScopeSQL + `) IS NOT NULL)`

// In the usual anchor-only case a negative lookup should not visit every
// pending binding. Drive it from the smaller set of non-anchor roles and
// probe the queue by primary key. A role can read groups on a different
// rule from the one which makes the census wide.
const bindingWidePeerSQL = `WITH wide_roles AS MATERIALIZED (
    SELECT DISTINCT role_id FROM kaname.role_rule_selectors
    WHERE arm<>'anchor' OR container_type IS NOT NULL
)
SELECT EXISTS (
    SELECT FROM wide_roles r
    CROSS JOIN LATERAL (
        SELECT b.id FROM kaname.access_bindings b
        WHERE b.role_id=r.role_id AND b.status='ACTIVE' OFFSET 0
    ) binding
    WHERE (SELECT (` + bindingGroupScopeSQL + `) IS TRUE
           FROM kaname.binding_reconcile_work w
           WHERE w.binding_id=binding.id AND ` + bindingActivePeerSQL + `))`

const bindingLeaseSQL = `UPDATE kaname.binding_reconcile_work w SET
           lease_token=gen_random_uuid(),
           lease_generation=CASE WHEN w.lease_token IS NOT NULL AND w.lease_generation>w.completed
                                 THEN w.lease_generation ELSE w.requested END,
           holder=$1,claimed_at=clock_timestamp(),
           recoveries=w.recoveries+(w.lease_token IS NOT NULL)::int,
           lease_until=clock_timestamp()+$2::interval
        WHERE w.binding_id=$3 AND w.completed<w.requested AND w.available_at<=statement_timestamp()
          AND (w.lease_until IS NULL OR w.lease_until<=statement_timestamp())
        RETURNING w.binding_id,w.lease_generation,w.lease_token::text,
          CASE WHEN w.pass_result IS NULL AND w.pass_id IS NOT NULL AND
               (w.lease_generation=w.requested OR EXISTS (
                    SELECT FROM kaname.binding_reconcile_census c WHERE c.pass_id=w.pass_id
                    AND c.binding_id=w.binding_id AND c.generation<=w.lease_generation))
               THEN w.pass_id::text ELSE '' END,
          CASE WHEN w.applied_generation=w.lease_generation THEN w.applied_result ELSE '' END`

func (q *BindingWorkQueue) ClaimBinding(ctx context.Context, lease time.Duration) (seed.BindingClaim, error) {
	var c seed.BindingClaim
	err := pgx.BeginTxFunc(ctx, q.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var candidate string
		var wide *bool
		var admitted bool
		if err := tx.QueryRow(ctx, bindingCandidateSQL).Scan(&candidate, &wide, &admitted); err != nil {
			return err
		}
		if admitted && wide != nil {
			peers := bindingWidePeerSQL
			if *wide {
				peers = bindingAnyGroupPeerSQL
			}
			var busy bool
			if err := tx.QueryRow(ctx, peers).Scan(&busy); err != nil {
				return err
			}
			admitted = !busy
		}
		if !admitted {
			if err := tx.QueryRow(ctx, bindingUnrelatedSQL, candidate).Scan(&candidate); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, bindingLeaseSQL, q.worker, lease, candidate).
			Scan(&c.ID, &c.Generation, &c.Token, &c.Pass, &c.Applied)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return seed.BindingClaim{}, nil
	}
	if err != nil {
		return seed.BindingClaim{}, err
	}
	return c, nil
}

func (q *BindingWorkQueue) RenewBinding(ctx context.Context, c seed.BindingClaim, lease time.Duration) (bool, error) {
	tag, err := q.pool.Exec(ctx, `WITH owned AS MATERIALIZED (
            SELECT lease_until FROM kaname.binding_reconcile_work
            WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$4 FOR UPDATE)
        UPDATE kaname.binding_reconcile_work
        SET lease_until=clock_timestamp()+$3::interval
        WHERE binding_id=$1 AND lease_token=$2::uuid AND (SELECT lease_until FROM owned)>clock_timestamp()
          AND lease_generation=$4`, string(c.ID), c.Token, lease, c.Generation)
	return tag.RowsAffected() == 1, err
}

// The queue row is always the last lock. Claim, renew, scheduling and ACK
// never wait for an IAM writer. After a concurrent renewal the clock must
// be read again, so check expiry in a second statement under the row lock.
// A blocked scheduler cannot pin an IAM transaction for an entire lease.
func recordBindingApplication(ctx context.Context, tx pgx.Tx, id domain.AccessBindingID, deferred bool) error {
	c, ok := seed.BindingClaimFromContext(ctx)
	if !ok {
		return nil
	}
	if c.ID != id || id == "" || c.Token == "" || c.Generation <= 0 {
		return seed.ErrBindingClaimLost
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	row, err := tx.Exec(ctx, `SELECT 1 FROM kaname.binding_reconcile_work
	    WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$3
	      AND completed<$3 AND requested>=$3 FOR UPDATE`, string(id), c.Token, c.Generation)
	if err != nil {
		return fmt.Errorf("binding: lock application receipt: %w", err)
	}
	if row.RowsAffected() != 1 {
		return seed.ErrBindingClaimLost
	}
	outcome := seed.BindingConvergeOutcomeConverged
	if deferred {
		outcome = seed.BindingConvergeOutcomeDeferred
	}
	row, err = tx.Exec(ctx, `UPDATE kaname.binding_reconcile_work
	    SET applied_generation=lease_generation,applied_result=$2
	    WHERE binding_id=$1 AND lease_until>clock_timestamp()
	      AND applied_generation IS DISTINCT FROM lease_generation`, string(id), outcome)
	if err != nil {
		return fmt.Errorf("binding: stage application receipt: %w", err)
	}
	if row.RowsAffected() != 1 {
		return seed.ErrBindingClaimLost
	}
	return nil
}

func (q *BindingWorkQueue) FinishBinding(ctx context.Context, c seed.BindingClaim, outcome string) (bool, error) {
	actual, err := q.AcknowledgeBinding(ctx, c, outcome)
	return actual != "", err
}

func (q *BindingWorkQueue) AcknowledgeBinding(ctx context.Context, c seed.BindingClaim, outcome string) (string, error) {
	if outcome != seed.BindingConvergeOutcomeConverged && outcome != seed.BindingConvergeOutcomeFailed && outcome != seed.BindingConvergeOutcomeDeferred {
		return "", fmt.Errorf("unknown binding outcome %q", outcome)
	}
	// Observe at most the acquired generation. A newer request stays pending.
	// P8 retries at the tail, then reports a failure. The durable work itself
	// is retained with bounded backoff until it can be applied.
	// Resolve an ambiguous COMMIT before treating a lost response as a failure.
	// Lock first so the result cannot race a still-committing application.
	var resolved string
	stat := q.pool.Stat()
	err := q.pool.QueryRow(ctx, `WITH receipt AS MATERIALIZED (
        SELECT CASE WHEN applied_generation=$3 THEN applied_result ELSE $5::text END AS outcome,
               lease_until AS owned_until,holder AS worker,queued_at AS enqueued
        FROM kaname.binding_reconcile_work
        WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$3 FOR UPDATE),
      finished AS (
      UPDATE kaname.binding_reconcile_work w SET
        lease_token=NULL,lease_until=NULL,lease_generation=NULL,holder=NULL,
        completed=CASE WHEN outcome='failed' THEN completed ELSE $3 END,
        successes=successes+(outcome='converged')::int,
        last_success_at=CASE WHEN outcome='converged' THEN clock_timestamp() ELSE last_success_at END,
        last_worker=CASE WHEN outcome='converged' THEN holder ELSE last_worker END,
        failures=CASE WHEN outcome='failed' THEN failures+1 ELSE 0 END,
        available_at=CASE WHEN outcome='failed' THEN clock_timestamp()+make_interval(secs=>least(30,1<<least(failures,5)))
                     ELSE clock_timestamp() END,
        pass_attempts=pass_attempts+(pass_id::text IS NOT DISTINCT FROM $4 AND $4<>'')::int,
        pass_result=CASE WHEN pass_id::text=$4 AND (outcome<>'failed' OR pass_attempts>0) THEN outcome ELSE pass_result END
      FROM receipt
      WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$3 AND receipt.owned_until>clock_timestamp()
        AND completed<$3 AND requested>=$3
      RETURNING outcome,w.claimed_at,receipt.worker,receipt.enqueued),
      observed AS (
        INSERT INTO kaname.binding_reconcile_observation
          (binding_id,generation,worker,claimed_at,queued_at,outcome,recovered,attempts,
           pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
        SELECT $1,$3,worker,claimed_at,enqueued,outcome,$7::boolean OR outcome<>$5,
               $6::jsonb->'attempts',$8,$9,$10,$11,$12
        FROM finished WHERE $6::jsonb IS NOT NULL
      )
      SELECT outcome FROM finished`, string(c.ID), c.Token, c.Generation, c.Pass, outcome,
		c.Observation, c.Applied != "", stat.AcquiredConns(), stat.MaxConns(), stat.EmptyAcquireCount(),
		stat.EmptyAcquireWaitTime().Nanoseconds(), stat.CanceledAcquireCount()).Scan(&resolved)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return resolved, err
}

// Include the pass itself so an older planner cannot accidentally inherit
// the provenance of a previous report. Restoring a database or changing its
// primary also requires a fresh startup, even with exactly the same image.
const bindingPassOrigin = `jsonb_build_array(pass_id,$2::text,
    (SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=current_database()),
    extract(epoch FROM pg_catalog.pg_postmaster_start_time()))`

// A single statement fixes a finite inventory even as registrations arrive.
// Any observer can join after a restart.
func (q *BindingWorkQueue) StartBindingPass(ctx context.Context, trigger string, interval time.Duration) (p seed.BindingPass, err error) {
	err = pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		var active, recent, originSupported, sameOrigin bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(pass_id::text,''),coalesce(started_at,'epoch'),coalesce(trigger_name,''),size,
            pass_id IS NOT NULL AND finished_at IS NULL,
            coalesce(started_at>clock_timestamp()-$1::interval,false),
            to_jsonb(s) ? 'pass_origin',coalesce(to_jsonb(s)->'pass_origin'=`+bindingPassOrigin+`,false),
            coalesce((to_jsonb(s)->'pass_origin')::text,'')
            FROM kaname.binding_reconcile_schedule s WHERE kind='converge' FOR UPDATE`, interval-interval/20, q.release).
			Scan(&p.ID, &p.Started, &p.Trigger, &p.Size, &active, &recent, &originSupported, &sameOrigin, &p.Origin); err != nil {
			return err
		}
		if active {
			return nil
		}
		if recent && trigger == "periodic" {
			// A peer may have published the report and lost its reply.
			// Rediscover that report without another census or another
			// publication.
			return nil
		}
		if recent && trigger == "startup" && q.release != "" && sameOrigin && p.Size > 0 {
			// Read the report in a new statement after the row lock. A
			// publisher may have committed while this planner was waiting.
			var reusable bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.binding_reconcile_report
			    WHERE pass_id=$1 AND expected=$2 AND examined=$2 AND witnessed=$2
			      AND converged=$2 AND failed=0 AND deferred=0)`, p.ID, p.Size).Scan(&reusable); err != nil {
				return err
			}
			if reusable {
				return nil
			}
		}
		if err := tx.QueryRow(ctx, `UPDATE kaname.binding_reconcile_schedule SET pass_id=gen_random_uuid(),
            started_at=clock_timestamp(),trigger_name=$1,finished_at=NULL
            WHERE kind='converge' RETURNING pass_id::text,started_at,trigger_name`, trigger).Scan(&p.ID, &p.Started, &p.Trigger); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO kaname.binding_reconcile_work AS w(binding_id,pass_id)
            SELECT id,$1::uuid FROM kaname.access_bindings WHERE status='ACTIVE' ORDER BY id
            ON CONFLICT (binding_id) DO UPDATE SET
                requested=w.requested+1,pass_id=excluded.pass_id,pass_result=NULL,pass_attempts=0,
                queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
                available_at=`+bindingEnqueueAvailableAt, p.ID)
		if err != nil {
			return err
		}
		p.Size = int(tag.RowsAffected())
		if originSupported {
			return tx.QueryRow(ctx, `UPDATE kaname.binding_reconcile_schedule
			    SET size=$1,pass_origin=`+bindingPassOrigin+` WHERE kind='converge'
			    RETURNING pass_origin::text`, p.Size, q.release).Scan(&p.Origin)
		}
		_, err = tx.Exec(ctx, `UPDATE kaname.binding_reconcile_schedule SET size=$1 WHERE kind='converge'`, p.Size)
		return err
	})
	return p, err
}

func (q *BindingWorkQueue) ReadBindingPass(ctx context.Context, p seed.BindingPass) (res seed.BackfillResult, done bool, err error) {
	// The work index can find one candidate without scanning the census.
	// Fast-return only for a known pending member of this active pass. All
	// decisions to publish or read a result still use the full census.
	var current, pending bool
	var failed []string
	err = q.pool.QueryRow(ctx, `WITH active AS MATERIALIZED (
         SELECT size FROM kaname.binding_reconcile_schedule
         WHERE kind='converge' AND pass_id=$1::uuid AND finished_at IS NULL
       ), pending AS MATERIALIZED (
         SELECT EXISTS(
           SELECT FROM active
           CROSS JOIN LATERAL (
             SELECT binding_id FROM kaname.binding_reconcile_work
             WHERE pass_id=$1::uuid AND pass_result IS NULL LIMIT 1
           ) w
           JOIN kaname.binding_reconcile_census c ON c.pass_id=$1::uuid AND c.binding_id=w.binding_id
           WHERE active.size=$2 AND active.size>0 AND c.result IS NULL
         ) AS found
       )
       SELECT EXISTS(SELECT FROM active),(SELECT found FROM pending),count(*),
         count(*) FILTER (WHERE result='converged'),count(*) FILTER (WHERE result='deferred'),
         coalesce(array_agg(binding_id ORDER BY binding_id) FILTER (WHERE result='failed'),ARRAY[]::text[])
       FROM kaname.binding_reconcile_census WHERE pass_id=$1::uuid AND NOT (SELECT found FROM pending)`, p.ID, p.Size).
		Scan(&current, &pending, &res.BindingsExamined, &res.BindingsReconciled, &res.BindingsDeferred, &failed)
	if err != nil || pending {
		return seed.BackfillResult{}, false, err
	}
	if res.BindingsExamined != p.Size {
		return seed.BackfillResult{}, false, fmt.Errorf("binding pass inventory changed: expected %d, found %d", p.Size, res.BindingsExamined)
	}
	res.BindingsFailed = len(failed)
	if res.BindingsReconciled+res.BindingsDeferred+res.BindingsFailed != p.Size {
		if !current {
			return seed.BackfillResult{}, false, errors.New("binding census incomplete after publication")
		}
		return seed.BackfillResult{}, false, nil
	}
	for _, id := range failed {
		res.FailedBindings = append(res.FailedBindings, domain.AccessBindingID(id))
	}
	if current {
		tag, err := q.pool.Exec(ctx, `UPDATE kaname.binding_reconcile_schedule SET finished_at=clock_timestamp()
             WHERE kind='converge' AND pass_id=$1::uuid AND finished_at IS NULL`, p.ID)
		if err != nil {
			return seed.BackfillResult{}, false, err
		}
		res.Executed = tag.RowsAffected() == 1 && p.Size > 0
	}
	// A startup can join an active pass or reuse a recent completed one.
	// Check the origin again at observation, including after a lost reply.
	// The report can outlive the schedule row. Match the captured origin
	// against this connection even if a successor has already taken over.
	// A stale or legacy observer can still read the original report.
	// Exclude the build (array index 1) from the diagnostic digest only
	// after matching it. A database reader can rederive the remaining
	// pass, database and primary identity without a build parameter.
	var sameOrigin *bool
	if err := q.pool.QueryRow(ctx, `WITH report AS (
		    SELECT r.*, `+bindingPassOrigin+` AS here
		    FROM kaname.binding_reconcile_report r
		    WHERE r.pass_id=$1 AND r.expected=$3 AND r.examined=$3 AND r.converged=$4 AND r.deferred=$5 AND r.failed=$6
		      AND r.witnessed=r.converged+r.deferred
		), checked AS (
		    SELECT r.*, CASE WHEN $2::text<>'' AND $9::text<>''
		      THEN r.here::text=$9 AND (s.pass_id IS NULL OR
		           coalesce(to_jsonb(s)->'pass_origin'=r.here,false)) END AS matches,
		      (s.pass_id IS NULL OR (s.finished_at=r.finished_at AND s.started_at=r.started_at
		        AND s.trigger_name=r.trigger_name AND s.size=r.expected)) AS consistent
		    FROM report r LEFT JOIN kaname.binding_reconcile_schedule s
		      ON s.kind='converge' AND s.pass_id=r.pass_id
		)
		SELECT fingerprint,matches,
		    CASE WHEN matches AND consistent AND $7::text='startup' AND trigger_name='startup'
		          AND started_at=$8 AND expected>0 AND expected=converged
		    THEN encode(sha256(convert_to((here - 1)::text,'UTF8')),'hex') ELSE '' END
		FROM checked`,
		p.ID, q.release, p.Size, res.BindingsReconciled, res.BindingsDeferred, res.BindingsFailed,
		p.Trigger, p.Started, p.Origin).Scan(&res.BindingFingerprint, &sameOrigin, &res.StartupOrigin); err != nil {
		return seed.BackfillResult{}, false, fmt.Errorf("binding pass report inconsistent: %w", err)
	}
	res.PreviousOrigin = sameOrigin != nil && !*sameOrigin
	return res, true, nil
}
