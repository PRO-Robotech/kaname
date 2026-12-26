// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package invite_mail_outbox

import (
	"context"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/jackc/pgx/v5"
)

// Skip a live attempt here for progress and check again after locking the
// source. A Claim may commit a new stamp between this snapshot and the lock.
const lockExpiredLetters = `
	SELECT m.id
	FROM kaname.invite_mail_outbox m
	LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
	WHERE m.event_type IN ('mail.recovery.send','mail.verification.send','mail.email-change.send')
	  AND m.payload ? 'code'
	  AND (d.lease_until IS NULL OR d.lease_until<=statement_timestamp())
	  AND (d.terminal OR kaname.bearer_letter_deadline_v1(m.event_type,m.payload,m.resource_id,m.created_at)
	                     <= statement_timestamp()-$1::interval)
	ORDER BY m.id LIMIT $2 FOR UPDATE OF m SKIP LOCKED`

// Only an unattempted obligation can disappear. Keep accepted receipts for
// normal sent-mail retention and keep the original stamp for owner review.
// Never infer SMTP acceptance from expiry. A stale Finish loses its token.
const retireExpiredLetters = `
	WITH stamped AS MATERIALIZED (
	    SELECT d.mail_id,d.terminal FROM kaname.invite_mail_delivery d
	    WHERE d.mail_id=ANY($1::bigint[])
	      AND (d.lease_until IS NULL OR d.lease_until<=statement_timestamp())
	    ORDER BY d.mail_id FOR UPDATE SKIP LOCKED
	), closed AS (
	    UPDATE kaname.invite_mail_delivery d SET terminal=true,lease_token=NULL,lease_until=NULL
	    FROM stamped s WHERE d.mail_id=s.mail_id
	    RETURNING d.mail_id,s.terminal AS was_terminal
	), scrubbed AS (
	    UPDATE kaname.invite_mail_outbox m SET payload=m.payload-'code',
	        attempt_count=greatest(m.attempt_count,$2),
	        last_error=CASE WHEN c.was_terminal THEN m.last_error
	                      WHEN m.event_type='mail.recovery.send' THEN 'recovery code no longer usable'
	                      ELSE 'invalid mail intent' END
	    FROM closed c WHERE m.id=c.mail_id RETURNING m.id
	), accepted AS (
	    UPDATE kaname.invite_mail_outbox m SET payload=m.payload-'code'
	    WHERE id=ANY($1) AND sent_at IS NOT NULL
	      AND NOT EXISTS (SELECT FROM kaname.invite_mail_delivery d WHERE d.mail_id=m.id)
	    RETURNING m.id
	), discarded AS (
	    DELETE FROM kaname.invite_mail_outbox m
	    WHERE id=ANY($1) AND sent_at IS NULL
	      AND NOT EXISTS (SELECT FROM kaname.invite_mail_delivery d WHERE d.mail_id=m.id)
	    RETURNING m.id
	)
	SELECT (SELECT count(*) FROM scrubbed)+(SELECT count(*) FROM accepted)+(SELECT count(*) FROM discarded)`

// SweepExpiredBearerLetters uses the delivery order protocol → source → stamp.
// READ COMMITTED gives the second statement a fresh view of the stamp. Both
// changes and the attempt disposition roll back together, including on cancel.
func (q *DeliveryQueue) SweepExpiredBearerLetters(ctx context.Context, grace time.Duration, batch int) (int64, bool, error) {
	if batch <= 0 || grace < 0 || q.maxAttempts <= 0 {
		return 0, false, iamerr.Wrapf(iamerr.ErrInvalidArg, "invalid bearer letter sweep bounds")
	}
	tx, err := q.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, false, err
	}
	defer rollbackDelivery(ctx, tx)
	if _, err := lockDeliveryProtocol(ctx, tx); err != nil {
		return 0, false, err
	}
	rows, err := tx.Query(ctx, lockExpiredLetters, grace, batch)
	if err != nil {
		return 0, false, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, false, err
	}
	var count int64
	if len(ids) != 0 {
		if err := tx.QueryRow(ctx, retireExpiredLetters, ids, q.maxAttempts).Scan(&count); err != nil {
			return 0, false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, err
	}
	return count, count >= int64(batch), nil
}
