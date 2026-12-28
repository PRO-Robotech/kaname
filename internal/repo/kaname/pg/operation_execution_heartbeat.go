// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const operationHeartbeatQueryTimeout = 3 * time.Second

// Keep the ordinary renewal and the reason to defer a negative result in
// the same statement. Only a live seal observed on the original writer
// can defer cancellation. The receipt projection grants no writer rights.
const operationHeartbeatSQL = executingOperation + `
, renewed AS (` + renewingOperation + ` RETURNING 1
), transfer AS MATERIALIZED (
    SELECT p.operation_seal,p.operation_timeline,o.execution_started_at,o.execution_due_at,
           clock_timestamp() AS observed
    FROM locked o CROSS JOIN ONLY kaname.delivery_protocol p
    JOIN kaname.operation_execution_instance i
      ON (i.instance_id,i.primary_timeline,i.live_seal)=(p.operation_instance,p.operation_timeline,p.operation_seal)
    WHERE NOT EXISTS (SELECT FROM renewed)
      AND NOT o.done AND o.execution_token=$2
      AND (o.execution_effect IS NULL OR o.execution_effect='cutoff')
      AND (o.execution_instance,o.execution_epoch)=($3::uuid,$4::uuid)
      AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
      AND p.singleton AND NOT p.leased AND NOT p.pending AND p.response_review_pending
      AND p.operation_approved_epoch IS NULL
)
SELECT EXISTS (SELECT FROM renewed),t.operation_seal,t.operation_timeline,t.execution_due_at,
       coalesce(floor(extract(epoch FROM t.execution_due_at-t.observed)*1000)::bigint,0)
FROM (SELECT 1) s
LEFT JOIN transfer t ON t.execution_started_at<=t.observed AND t.execution_due_at>t.observed`

// Once a live seal is observed the heartbeat can follow its exact lease
// across reconnects. While waiting, every probe is read-only. On success,
// the attempt still has to apply its effect under the original deadline.
func (e *operationExecution) HeartbeatExecution(ctx context.Context) (bool, error) {
	authority := e.authority.Load()
	if authority == nil {
		return false, nil
	}
	probe, release := context.WithTimeout(ctx, operationHeartbeatQueryTimeout)
	started := time.Now()
	var renewed bool
	var seal pgtype.UUID
	var sourceTimeline pgtype.Text
	var due pgtype.Timestamptz
	var remainingMilliseconds int64
	err := e.owner.pool.QueryRow(probe, operationHeartbeatSQL, e.id, e.token, authority.instance, authority.epoch).
		Scan(&renewed, &seal, &sourceTimeline, &due, &remainingMilliseconds)
	release()
	if err != nil || renewed || !seal.Valid || remainingMilliseconds <= 0 {
		return renewed, err
	}
	// Anchor the DB's remaining time to the start of the round trip to
	// avoid adding query latency to the available time. The deadline and
	// exact attempt are also checked by PostgreSQL at every observation.
	budget := time.Duration(min(remainingMilliseconds, 30_000)) * time.Millisecond
	wait, cancel := context.WithDeadline(ctx, started.Add(budget))
	defer cancel()
	return e.waitForOperationPrimary(wait, authority, seal, sourceTimeline, due)
}

const waitingForOperationPrimarySQL = `
SELECT p.operation_seal IS NOT DISTINCT FROM $5::uuid AND p.operation_timeline=$6
           AND NOT p.leased AND NOT p.pending AND p.response_review_pending AND p.operation_approved_epoch IS NULL,
       p.leased AND NOT p.pending AND NOT p.response_review_pending AND p.operation_seal IS NULL
           AND p.operation_approved_epoch=p.operation_epoch AND p.operation_timeline IS NOT DISTINCT FROM i.primary_timeline
           AND p.operation_timeline COLLATE "C">$6 AND current_setting('transaction_read_only')='off'
FROM ONLY kaname.operations o CROSS JOIN ONLY kaname.delivery_protocol p
JOIN kaname.operation_execution_instance i ON i.instance_id=p.operation_instance
WHERE o.id=$1 AND NOT o.done AND o.execution_token=$2 AND o.execution_review IS NULL
  AND (o.execution_effect IS NULL OR o.execution_effect='cutoff')
  AND (o.execution_instance,o.execution_epoch)=($3::uuid,$4::uuid)
  AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
  AND p.singleton AND o.execution_due_at=$7 AND o.execution_due_at>clock_timestamp()
  AND o.execution_started_at<=clock_timestamp()`

func (e *operationExecution) waitForOperationPrimary(ctx context.Context, authority *operationExecutionAuthority,
	seal pgtype.UUID, sourceTimeline pgtype.Text, due pgtype.Timestamptz,
) (bool, error) {
	delay := 250 * time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timer.C:
		}
		var sealed, active bool
		probe, release := context.WithTimeout(ctx, operationHeartbeatQueryTimeout)
		err := e.owner.pool.QueryRow(probe, waitingForOperationPrimarySQL, e.id, e.token,
			authority.instance, authority.epoch, seal, sourceTimeline, due).Scan(&sealed, &active)
		release()
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return false, nil
		case err == nil:
			if active || !sealed {
				return active, nil
			}
		case !operationTransferConnectionInterrupted(err):
			return false, err
		}
		delay = min(2*delay, time.Second)
		timer.Reset(delay)
	}
}

// A transport break is only eligible after the read of the sealed attempt.
// Database rejections, including cancellation and read-only writes, do not
// become evidence of a handoff.
func operationTransferConnectionInterrupted(err error) bool {
	var server *pgconn.PgError
	if errors.As(err, &server) {
		return server.Code == "57P01" || server.Code == "57P03" || server.Code == "08006"
	}
	var network *net.OpError
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, pgconn.ErrConnClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
