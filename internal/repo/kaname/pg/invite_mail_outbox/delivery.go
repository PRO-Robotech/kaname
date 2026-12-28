// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package invite_mail_outbox

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/deliverygate"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DeliveryClaim addresses one attempt and carries the immutable mail stamp.
type DeliveryClaim struct {
	ID            int64
	Generation    string
	Token         string
	MessageKey    string
	MessageDomain string
	MessageDate   time.Time
	EventType     string
	Payload       []byte
	Attempts      int
	// The clock sample is tied to a local monotonic reading taken before the
	// query. Using it bounds the time remaining conservatively across COMMIT.
	DatabaseTime     time.Time
	ClockSampleStart time.Time
	LegacyDeadline   time.Time
	RecoveryCodeUsed bool
}

type DeliveryOutcome uint8

const (
	DeliveryAccepted DeliveryOutcome = iota + 1
	DeliveryRetry
	DeliveryPoisoned
	DeliveryInvalid
	DeliveryObsolete
)

var ErrDeliveryClaimLost = errors.New("invite mail: delivery claim is no longer current")

// ErrDeliveryClaimContended means the selection budget ended as a candidate became unavailable.
var ErrDeliveryClaimContended = errors.New("invite mail: claim candidate became unavailable")

const DeliveryPartitionColumn = "resource_id"

const maxClaimSelections = 4

type DeliveryQueue struct {
	pool        *pgxpool.Pool
	maxAttempts int
}

func NewDeliveryQueue(pool *pgxpool.Pool, maxAttempts int) *DeliveryQueue {
	return &DeliveryQueue{pool: pool, maxAttempts: maxAttempts}
}

// A live or delayed head still owns its recipient's order. A legacy poison
// left behind a delivered successor keeps its former disposition on handoff.
const deliveryCandidateSQL = `
	SELECT m.id,m.event_type,m.payload,m.resource_id,m.created_at
	FROM kaname.invite_mail_outbox m LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
	WHERE m.sent_at IS NULL
	  AND (d.mail_id IS NULL OR (NOT d.terminal AND d.available_at<=statement_timestamp()
	       AND (d.lease_until IS NULL OR d.lease_until<=statement_timestamp())))
	  AND (d.mail_id IS NOT NULL OR m.attempt_count<$1 OR NOT EXISTS (
	       SELECT FROM kaname.invite_mail_outbox s WHERE s.` + DeliveryPartitionColumn + `=m.` + DeliveryPartitionColumn + `
	         AND s.id>m.id AND s.sent_at IS NOT NULL))
	  AND NOT EXISTS (
	      SELECT FROM kaname.invite_mail_outbox p LEFT JOIN kaname.invite_mail_delivery pd ON pd.mail_id=p.id
	      WHERE p.` + DeliveryPartitionColumn + `=m.` + DeliveryPartitionColumn + ` AND p.id<m.id AND p.sent_at IS NULL
	        AND (pd.mail_id IS NOT NULL AND NOT pd.terminal OR pd.mail_id IS NULL AND (
	             p.attempt_count<$1 OR NOT EXISTS (
	             SELECT FROM kaname.invite_mail_outbox s WHERE s.` + DeliveryPartitionColumn + `=p.` + DeliveryPartitionColumn + `
	               AND s.id>p.id AND s.sent_at IS NOT NULL)))
	  )
	ORDER BY m.attempt_count,m.id LIMIT 1 FOR UPDATE OF m SKIP LOCKED`

// Claim commits before handing any mail to the transport. The protocol row
// locks a transition only for this database transaction, never for SMTP.
func (q *DeliveryQueue) Claim(ctx context.Context, lease time.Duration, domain string) (*DeliveryClaim, error) {
	for range maxClaimSelections {
		claim, err := q.claimCandidate(ctx, lease, domain)
		if !errors.Is(err, ErrDeliveryClaimContended) {
			return claim, err
		}
		// A concurrent claim committed after the selection snapshot. Start a
		// fresh transaction so the previous recipient's row stays unlocked.
	}
	return nil, ErrDeliveryClaimContended
}

func (q *DeliveryQueue) claimCandidate(ctx context.Context, lease time.Duration, domain string) (*DeliveryClaim, error) {
	tx, err := q.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollbackDelivery(ctx, tx)
	admitted, err := deliverygate.TryClaim(ctx, tx)
	if err != nil || !admitted {
		return nil, err
	}
	protocol, err := lockDeliveryProtocol(ctx, tx)
	if err != nil || !protocol.leased || protocol.pending {
		return nil, err
	}
	claim := DeliveryClaim{Generation: protocol.generation}
	var recipient string
	var queuedAt time.Time
	err = tx.QueryRow(ctx, deliveryCandidateSQL, q.maxAttempts).Scan(&claim.ID, &claim.EventType, &claim.Payload, &recipient, &queuedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if claim.EventType == EventRecoverySend {
		claim.LegacyDeadline, claim.RecoveryCodeUsed, err = recoveryCodeState(ctx, tx, claim.Payload, recipient, queuedAt)
		if err != nil {
			return nil, err
		}
	}
	err = tx.QueryRow(ctx, `INSERT INTO kaname.invite_mail_delivery AS d(mail_id,message_domain,lease_token,lease_until)
		VALUES ($1,$2,gen_random_uuid(),clock_timestamp()+make_interval(secs=>$3))
		ON CONFLICT(mail_id) DO UPDATE SET message_domain=coalesce(nullif(d.message_domain,''),excluded.message_domain),
			lease_token=excluded.lease_token,lease_until=excluded.lease_until
		WHERE NOT d.terminal AND d.available_at<=clock_timestamp()
			AND (d.lease_until IS NULL OR d.lease_until<=clock_timestamp())
		RETURNING message_key::text,message_domain,message_date,lease_token::text`, claim.ID, domain, lease.Seconds()).
		Scan(&claim.MessageKey, &claim.MessageDomain, &claim.MessageDate, &claim.Token)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrDeliveryClaimContended
	}
	if err != nil {
		return nil, err
	}
	// Once the exact deadline of a legacy letter is established, keep it with
	// the attempt. The code row can disappear before another worker retries.
	confirmedDeadline := ""
	if !claim.LegacyDeadline.IsZero() {
		confirmedDeadline = claim.LegacyDeadline.UTC().Format(time.RFC3339Nano)
	}
	claim.ClockSampleStart = time.Now()
	err = tx.QueryRow(ctx, `UPDATE kaname.invite_mail_outbox SET
		attempt_count=CASE WHEN attempt_count >= $2 THEN 1 ELSE attempt_count+1 END,
		payload=CASE WHEN $3::text='' THEN payload ELSE jsonb_set(payload,'{code_expires_at}',to_jsonb($3::text)) END
		WHERE id=$1 RETURNING attempt_count,clock_timestamp()`, claim.ID, q.maxAttempts, confirmedDeadline).Scan(&claim.Attempts, &claim.DatabaseTime)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &claim, nil
}

// The writer inserts the code and its letter in one transaction, so their
// created_at defaults match. The unique digest and recipient bind the lookup
// to that code without locking it. Without a matching record, only a deadline
// already present in the payload can be trusted.
func recoveryCodeState(ctx context.Context, tx pgx.Tx, payload []byte, recipient string, queuedAt time.Time) (time.Time, bool, error) {
	var letter struct {
		Code     string          `json:"code"`
		Deadline json.RawMessage `json:"code_expires_at"`
	}
	if err := json.Unmarshal(payload, &letter); err != nil || letter.Code == "" {
		return time.Time{}, false, nil
	}
	var deadline time.Time
	var used bool
	digest := domain.PresentedRecoveryCode(letter.Code).Digest()
	err := tx.QueryRow(ctx, `SELECT expires_at,consumed_at IS NOT NULL FROM kaname.recovery_codes
		WHERE code_digest=$1 AND user_id=$2 AND created_at=$3`, string(digest), recipient, queuedAt).Scan(&deadline, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if len(letter.Deadline) != 0 {
		return time.Time{}, used, err
	}
	return deadline, used, err
}

// Finish locks in the same order as Claim. The database checks the lease after
// both locks, so a late acknowledgement cannot finish a replacement attempt.
func (q *DeliveryQueue) Finish(ctx context.Context, claim DeliveryClaim, outcome DeliveryOutcome, delay time.Duration) error {
	var failure string
	switch outcome {
	case DeliveryAccepted:
	case DeliveryRetry:
		failure = "SMTP temporarily refused delivery"
	case DeliveryPoisoned:
		failure = "SMTP delivery parked for redrive"
	case DeliveryInvalid:
		failure = "invalid mail intent"
	case DeliveryObsolete:
		failure = "recovery code no longer usable"
	default:
		return errors.New("invite mail: invalid delivery outcome")
	}

	tx, err := q.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackDelivery(ctx, tx)
	// A pause blocks fresh claims. Finishing an already accepted attempt after
	// the pause keeps the receipt and lets the operator drain before downgrade.
	protocol, err := lockDeliveryProtocol(ctx, tx)
	if err != nil {
		return err
	}
	if protocol.pending || protocol.generation != claim.Generation {
		return ErrDeliveryClaimLost
	}
	var id int64
	if err := tx.QueryRow(ctx, `SELECT id FROM kaname.invite_mail_outbox WHERE id=$1 AND sent_at IS NULL FOR UPDATE`, claim.ID).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeliveryClaimLost
		}
		return err
	}
	tag, err := tx.Exec(ctx, `SELECT 1 FROM kaname.invite_mail_delivery WHERE mail_id=$1 AND lease_token=$2::uuid FOR UPDATE`, id, claim.Token)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDeliveryClaimLost
	}
	terminal := outcome == DeliveryInvalid || outcome == DeliveryObsolete
	if _, err := tx.Exec(ctx, `UPDATE kaname.invite_mail_outbox SET
		sent_at=CASE WHEN $2 THEN clock_timestamp() ELSE sent_at END,last_error=nullif($3,''),
		attempt_count=CASE WHEN $4 THEN greatest(attempt_count,$5) ELSE attempt_count END WHERE id=$1`,
		id, outcome == DeliveryAccepted, failure, outcome == DeliveryPoisoned || terminal, q.maxAttempts); err != nil {
		return err
	}
	// Check the database clock after any source-row work. A stale result
	// rolls back the source modification and preserves the recovery stamp.
	if outcome == DeliveryAccepted {
		tag, err = tx.Exec(ctx, `DELETE FROM kaname.invite_mail_delivery
			WHERE mail_id=$1 AND lease_token=$2::uuid AND lease_until>clock_timestamp()`, id, claim.Token)
	} else {
		tag, err = tx.Exec(ctx, `UPDATE kaname.invite_mail_delivery SET lease_token=NULL,lease_until=NULL,
			available_at=clock_timestamp()+make_interval(secs=>$3),terminal=$4
			WHERE mail_id=$1 AND lease_token=$2::uuid AND lease_until>clock_timestamp()`,
			id, claim.Token, delay.Seconds(), terminal)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDeliveryClaimLost
	}
	return tx.Commit(ctx)
}

type deliveryProtocol struct {
	generation string
	leased     bool
	pending    bool
}

func lockDeliveryProtocol(ctx context.Context, tx pgx.Tx) (deliveryProtocol, error) {
	var p deliveryProtocol
	// The delivery fence accepts this generation only in the claim or ACK transaction.
	err := tx.QueryRow(ctx, `WITH protocol AS MATERIALIZED (
		SELECT generation, leased, pending FROM kaname.delivery_protocol WHERE singleton FOR SHARE
	) SELECT kaname.mark_delivery_fence_generation_v1(generation, 'mail'), leased, pending FROM protocol`).
		Scan(&p.generation, &p.leased, &p.pending)
	return p, err
}

func rollbackDelivery(ctx context.Context, tx pgx.Tx) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_ = tx.Rollback(cleanup)
}
