// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/deliverygate"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/stretchr/testify/require"
)

func TestDeliveryTransferGateDrainsExistingClaims(t *testing.T) {
	r := auditFixture(t)
	firstSeat, nextSeat := identityLifecycleSingle(t, r), identityLifecycleSingle(t, r)
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	protocol := deliveryProtocolRead(t, ctx, r.admin)
	// A single unrelated advisory lock cannot suspend the queues. Run
	// before creating work so this also checks that no prior claim matters.
	for _, seed := range []int64{0, 1} {
		other, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(other)
		_, err = other.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(
			pg_catalog.hashtextextended('kaname.delivery_protocol/transport-claims',$1))`, seed)
		require.NoError(t, err)
		claim, err := firstSeat.runtime.Begin(ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(claim)
		allowed, err := deliverygate.TryClaim(ctx, claim)
		require.NoError(t, err)
		require.True(t, allowed)
		require.NoError(t, other.Rollback(ctx))
		owner, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(owner)
		held, err := deliverygate.TryDrain(ctx, owner)
		require.NoError(t, err)
		require.False(t, held, "either shared lock protects an admitted claim")
		require.NoError(t, claim.Rollback(ctx))
		held, err = deliverygate.TryDrain(ctx, owner)
		require.NoError(t, err)
		require.True(t, held)
		require.NoError(t, owner.Rollback(ctx))
	}
	firstAudit := auditEvent(t, r, 421)
	firstMail := seedDeliverySnapshotMail(t, r, "transfer-first-recipient")
	entered := make(chan audit.Record, 1)
	ackAudit := make(chan struct{})
	auditDone := deliverAsync(ctx, auditWorker(t, firstSeat, func(ctx context.Context, event audit.Record) error {
		entered <- event
		select {
		case <-ackAudit:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	select {
	case event := <-entered:
		require.Equal(t, firstAudit, event.ID)
		verifyAuditRecord(t, r, event)
	case result := <-auditDone:
		t.Fatalf("audit attempt returned before reaching its receiver: %+v", result)
	case <-ctx.Done():
		t.Fatal("audit attempt did not reach its receiver")
	}
	const domain = "sender.example.invalid"
	firstQueue := invite_mail_outbox.NewDeliveryQueue(firstSeat.runtime, 3)
	firstClaim, err := firstQueue.Claim(ctx, 30*time.Second, domain)
	require.NoError(t, err)
	require.NotNil(t, firstClaim)
	require.Equal(t, firstMail, firstClaim.ID)
	require.Equal(t, protocol.generation, firstClaim.Generation)
	require.NotEmpty(t, firstClaim.MessageKey)
	require.Equal(t, 1, firstClaim.Attempts)

	// Each queue has a second eligible candidate while the first delivery is in flight.
	nextAudit := auditEvent(t, r, 422)
	nextMail := seedDeliverySnapshotMail(t, r, "transfer-next-recipient")
	var received []audit.Record
	nextWorker := auditWorker(t, nextSeat, func(_ context.Context, event audit.Record) error {
		received = append(received, event)
		return nil
	})
	nextQueue := invite_mail_outbox.NewDeliveryQueue(nextSeat.runtime, 3)
	state := func() string {
		t.Helper()
		var snapshot string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT jsonb_build_object(
			'audit', (SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),to_jsonb(d)) ORDER BY a.id)
				FROM kaname.audit_outbox a LEFT JOIN kaname.audit_delivery d ON d.event_id=a.id WHERE a.id IN ($1,$2)),
			'mail', (SELECT jsonb_agg(jsonb_build_array(to_jsonb(m),to_jsonb(d)) ORDER BY m.id)
				FROM kaname.invite_mail_outbox m LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id WHERE m.id IN ($3,$4))
		)::text`, firstAudit, nextAudit, firstMail, nextMail).Scan(&snapshot))
		return snapshot
	}
	assertClaimsPaused := func() {
		t.Helper()
		before := state()
		moved, err := nextWorker.DeliverOne(ctx)
		require.NoError(t, err)
		require.False(t, moved, "new audit attempt must be paused")
		require.Empty(t, received)
		claim, err := nextQueue.Claim(ctx, 30*time.Second, domain)
		require.NoError(t, err)
		require.Nil(t, claim, "new mail attempt must be paused")
		require.Equal(t, before, state(), "paused claims must preserve both source rows and leases")
	}
	assertMailSent := func(id int64) {
		t.Helper()
		var acknowledged bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT m.sent_at IS NOT NULL AND m.attempt_count=1
			AND m.last_error IS NULL AND d.mail_id IS NULL
			FROM kaname.invite_mail_outbox m LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
			WHERE m.id=$1`, id).Scan(&acknowledged))
		require.True(t, acknowledged, "mail %d must have one acknowledged attempt and no remaining lease", id)
	}

	drain, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(drain)
	held, err := deliverygate.TryDrain(ctx, drain)
	require.NoError(t, err)
	require.True(t, held, "committed claims must release their shared admission locks before transport")
	contender, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(contender)
	held, err = deliverygate.TryDrain(ctx, contender)
	require.NoError(t, err)
	require.False(t, held, "a second drain cannot take over the first")
	require.NoError(t, contender.Rollback(ctx))
	assertClaimsPaused()

	close(ackAudit)
	require.NoError(t, firstQueue.Finish(ctx, *firstClaim, invite_mail_outbox.DeliveryAccepted, 0))
	select {
	case result := <-auditDone:
		require.NoError(t, result.err)
		require.True(t, result.moved, "audit ACK must commit under the held drain lock")
	case <-ctx.Done():
		t.Fatal("audit ACK did not complete under the held drain lock")
	}
	auditSentCounts(t, r, []string{firstAudit}, 1)
	assertMailSent(firstMail)
	assertClaimsPaused()
	beforeResume := state()
	require.NoError(t, drain.Rollback(ctx))
	require.Equal(t, protocol, deliveryProtocolRead(t, ctx, r.admin))
	require.Equal(t, beforeResume, state(), "cancelling maintenance must preserve committed ACKs and queued work")

	moved, err := nextWorker.DeliverOne(ctx)
	require.NoError(t, err)
	require.True(t, moved)
	require.Len(t, received, 1)
	require.Equal(t, nextAudit, received[0].ID)
	verifyAuditRecord(t, r, received[0])
	nextClaim, err := nextQueue.Claim(ctx, 30*time.Second, domain)
	require.NoError(t, err)
	require.NotNil(t, nextClaim)
	require.Equal(t, nextMail, nextClaim.ID)
	require.Equal(t, protocol.generation, nextClaim.Generation)
	require.Equal(t, 1, nextClaim.Attempts)
	require.NoError(t, nextQueue.Finish(ctx, *nextClaim, invite_mail_outbox.DeliveryAccepted, 0))
	auditSentCounts(t, r, []string{nextAudit}, 1)
	assertMailSent(nextMail)
	final := state()

	require.ErrorIs(t, firstQueue.Finish(ctx, *firstClaim, invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
	require.ErrorIs(t, nextQueue.Finish(ctx, *nextClaim, invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
	moved, err = nextWorker.DeliverOne(ctx)
	require.NoError(t, err)
	require.False(t, moved)
	require.Len(t, received, 1, "an acknowledged event must not return to the audit receiver")
	claim, err := nextQueue.Claim(ctx, 30*time.Second, domain)
	require.NoError(t, err)
	require.Nil(t, claim, "an acknowledged letter must not return to the queue")
	require.Equal(t, final, state(), "duplicate delivery probes must preserve the durable ACKs")
}
