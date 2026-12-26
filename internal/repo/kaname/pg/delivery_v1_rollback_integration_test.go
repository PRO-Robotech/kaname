// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type earlyDeliveryStep struct {
	query string
	args  []any
}

func requireEarlyDeliveryACK(t *testing.T, r protocolRig, steps ...earlyDeliveryStep) {
	t.Helper()
	tx, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(tx)
	for _, step := range steps {
		tag, err := tx.Exec(r.ctx, step.query, step.args...)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	require.NoError(t, tx.Commit(r.ctx))
}

// Successful ACK statements from the leased workers at 0f3e9ec. Keep the
// checks on the source, protocol, and original lease in the same transaction.
func confirmEarlyLeasedMail(t *testing.T, r protocolRig, claim invite_mail_outbox.DeliveryClaim) {
	t.Helper()
	requireEarlyDeliveryACK(t, r,
		earlyDeliveryStep{`SELECT generation::text,leased,pending FROM kaname.delivery_protocol
 WHERE singleton AND generation=$1::uuid AND NOT pending FOR SHARE`, []any{claim.Generation}},
		earlyDeliveryStep{`SELECT id FROM kaname.invite_mail_outbox WHERE id=$1 AND sent_at IS NULL FOR UPDATE`, []any{claim.ID}},
		earlyDeliveryStep{`SELECT 1 FROM kaname.invite_mail_delivery WHERE mail_id=$1 AND lease_token=$2::uuid FOR UPDATE`,
			[]any{claim.ID, claim.Token}},
		earlyDeliveryStep{`UPDATE kaname.invite_mail_outbox SET sent_at=CASE WHEN $2 THEN clock_timestamp() ELSE sent_at END,
 last_error=nullif($3,''), attempt_count=CASE WHEN $4 THEN greatest(attempt_count,$5) ELSE attempt_count END WHERE id=$1`,
			[]any{claim.ID, true, "", false, 3}},
		earlyDeliveryStep{`DELETE FROM kaname.invite_mail_delivery WHERE mail_id=$1 AND lease_token=$2::uuid
 AND lease_until>clock_timestamp()`, []any{claim.ID, claim.Token}},
	)
}

func confirmEarlyLeasedAudit(t *testing.T, r protocolRig, claim earlyLeasedAudit) {
	t.Helper()
	requireEarlyDeliveryACK(t, r,
		earlyDeliveryStep{`SELECT 1 FROM kaname.delivery_protocol WHERE singleton AND generation=$1 AND NOT pending FOR SHARE`,
			[]any{claim.generation}},
		earlyDeliveryStep{`SELECT 1 FROM kaname.audit_outbox a WHERE a.id=$1 AND a.event_type=$2 AND a.created_at=$3
 AND a.status='pending' AND a.attempts=$4 AND a.next_attempt_at=$5 AND a.last_error IS NOT DISTINCT FROM $6
 AND to_jsonb(a)-ARRAY['id','event_type','created_at','status','attempts','next_attempt_at','sent_at','last_error']=$7::jsonb
 FOR UPDATE NOWAIT`, []any{claim.id, claim.eventType, claim.created, claim.attempts, claim.next, claim.lastError, claim.fields}},
		earlyDeliveryStep{`SELECT 1 FROM kaname.audit_delivery WHERE event_id=$1 AND generation=$2 AND lease_token=$3 FOR UPDATE NOWAIT`,
			[]any{claim.id, claim.generation, claim.token}},
		earlyDeliveryStep{`UPDATE kaname.audit_outbox SET status='sent', attempts=attempts+1,
 sent_at=clock_timestamp(),last_error=NULL WHERE id=$1`, []any{claim.id}},
		earlyDeliveryStep{`DELETE FROM kaname.audit_delivery WHERE event_id=$1 AND generation=$2 AND lease_token=$3
 AND lease_until>clock_timestamp()`, []any{claim.id, claim.generation, claim.token}},
	)
}

func earlyMailWasSent(t *testing.T, r protocolRig, id int64) bool {
	t.Helper()
	var sent bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT sent_at IS NOT NULL FROM kaname.invite_mail_outbox WHERE id=$1`, id).Scan(&sent))
	return sent
}

func testHistoricalMailDeliveryRollback(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_invite_mail_delivery.sql")
	require.EqualValues(t, 20261226220000, stage.version)
	r := deliveryFenceContractFixture(t, "Gen1", stage)
	provider := historicalMigrationProvider(t, r, stage)
	baseline := deliveryProtocolRead(t, r.ctx, r.admin)
	require.True(t, baseline.leased)
	down, err := provider.Down(r.ctx)
	require.NoError(t, err, "an empty active installation can roll back the mail stamp table")
	require.Equal(t, stage.version, down.Source.Version)
	_, err = provider.UpByOne(r.ctx)
	require.NoError(t, err)

	writer, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(writer)
	require.NoError(t, invite_mail_outbox.EmitTx(r.ctx, writer, "writer", r.a, "writer@example.invalid", ""))
	_, err = provider.Down(r.ctx)
	requireAccessDefinitionSQLState(t, err, "55P03")
	require.NoError(t, writer.Rollback(r.ctx))

	id := seedDeliveryFenceMail(t, r)
	claim, err := claimEarlyLeasedMail(r)
	require.NoError(t, err)
	require.Equal(t, id, claim.ID)
	require.NotEmpty(t, claim.MessageKey)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET leased=false,pending=false WHERE singleton`)
	require.NoError(t, err)
	_, err = provider.Down(r.ctx)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	require.False(t, earlyMailWasSent(t, r, id))
	confirmEarlyLeasedMail(t, r, claim)
	down, err = provider.Down(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, down.Source.Version)
	require.True(t, earlyMailWasSent(t, r, id))

	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET leased=true WHERE singleton`)
	require.NoError(t, err)
	var pending int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `INSERT INTO kaname.invite_mail_outbox(event_type,resource_id,payload)
 VALUES('mail.invite.send','missing-stamp-table','{"to":"pending@example.invalid"}') RETURNING id`).Scan(&pending))
	missing, err := claimEarlyLeasedMail(r)
	requireAccessDefinitionSQLState(t, err, "42P01")
	require.Empty(t, missing.Token, "a worker cannot hand a claim to transport without the attempt table")
	require.False(t, earlyMailWasSent(t, r, pending))
}

func testHistoricalAuditDeliveryRollback(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_audit_delivery.sql")
	require.EqualValues(t, 20261226230000, stage.version)
	require.EqualValues(t, 20261226220000, previous)
	pre := migrationStage{source: stage.source, version: previous}
	r := deliveryFenceContractFixture(t, "Gen1", pre)
	provider := historicalMigrationProvider(t, r, pre)
	event := auditEvent(t, r, 407)
	missing, err := claimEarlyLeasedAudit(r)
	requireAccessDefinitionSQLState(t, err, "42P01")
	require.Empty(t, missing.token)

	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	claim, err := claimEarlyLeasedAudit(r)
	require.NoError(t, err)
	require.Equal(t, event, claim.id)
	_, err = provider.Down(r.ctx)
	require.ErrorContains(t, err, "resolve outstanding audit attempts before rollback")
	confirmEarlyLeasedAudit(t, r, claim)
	auditSentCounts(t, r, []string{event}, 1)
	before := deliveryProtocolRead(t, r.ctx, r.admin)
	require.True(t, before.leased)
	for _, order := range [][2]string{{"audit_outbox", "invite_mail_outbox"}, {"invite_mail_outbox", "audit_outbox"}} {
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(tx)
		_, err = tx.Exec(r.ctx, "LOCK TABLE kaname."+order[0]+" IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		_, err = provider.Down(r.ctx)
		requireAccessDefinitionSQLState(t, err, "55P03")
		_, err = tx.Exec(r.ctx, "LOCK TABLE kaname."+order[1]+" IN ROW EXCLUSIVE MODE NOWAIT")
		require.NoError(t, err, "a rejected downgrade must leave the second write available")
		require.NoError(t, tx.Commit(r.ctx))
		require.Equal(t, before, deliveryProtocolRead(t, r.ctx, r.admin))
	}
	mail := seedDeliveryFenceMail(t, r)
	pending, err := claimEarlyLeasedMail(r)
	require.NoError(t, err)
	require.Equal(t, mail, pending.ID)
	_, err = provider.DownTo(r.ctx, 20261226215000)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	require.Equal(t, before, deliveryProtocolRead(t, r.ctx, r.admin))
	auditSentCounts(t, r, []string{event}, 1)
	confirmEarlyLeasedMail(t, r, pending)
	down, err := provider.Down(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, down.Source.Version)
	paused := deliveryProtocolRead(t, r.ctx, r.admin)
	require.False(t, paused.pending)
	require.False(t, paused.leased)
	require.NotEqual(t, before.generation, paused.generation)

	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	var restored testDeliveryProtocolState
	for _, generation := range []string{before.generation, paused.generation} {
		err := restored.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, generation))
		require.ErrorIs(t, err, pgx.ErrNoRows)
	}
	require.Equal(t, paused, deliveryProtocolRead(t, r.ctx, r.admin))
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET pending=true WHERE singleton`)
	require.NoError(t, err)
	require.NoError(t, restored.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, paused.generation)))
	require.True(t, restored.leased)
	missing, err = claimEarlyLeasedAudit(r)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.Empty(t, missing.token, "the old audit consumer must not repeat an acknowledged event after rollback and reapplication")
	auditSentCounts(t, r, []string{event}, 1)
}
