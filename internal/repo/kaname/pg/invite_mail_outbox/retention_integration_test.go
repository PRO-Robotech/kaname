// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package invite_mail_outbox_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestBearerRetentionPreservesDeliveryAndArchive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	ctx := t.Context()
	ownerDSN, runtimeDSN, role := terminalMailArchiveRoles(t, pgtest.NewEmptyDB(t))
	cfg, err := pgx.ParseConfig(ownerDSN)
	require.NoError(t, err)
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	_, err = provider.UpTo(ctx, 20261228044308)
	require.NoError(t, err)
	owner, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	defer owner.Close(context.Background())
	_, err = owner.Exec(ctx, "SELECT kaname.authority_protocol_grant_runtime($1::regrole)", role)
	require.NoError(t, err)
	runtime, err := pgxpool.New(ctx, runtimeDSN)
	require.NoError(t, err)
	defer runtime.Close()
	queue := invite_mail_outbox.NewDeliveryQueue(runtime, 3)
	claim := func(key string) *invite_mail_outbox.DeliveryClaim {
		t.Helper()
		require.NoError(t, pgx.BeginFunc(ctx, runtime, func(tx pgx.Tx) error {
			return invite_mail_outbox.EmitRecoveryUntilTx(ctx, tx, key, "acc-x", key+"@example.invalid", "ABCDE-FGH12", time.Now().Add(-time.Hour))
		}))
		c, err := queue.Claim(ctx, time.Minute, "relay.example.invalid")
		require.NoError(t, err)
		require.NotNil(t, c)
		return c
	}
	held := claim("held")
	retry := claim("retry")
	require.NoError(t, queue.Finish(ctx, *retry, invite_mail_outbox.DeliveryRetry, time.Hour))
	terminal := claim("terminal")
	require.NoError(t, queue.Finish(ctx, *terminal, invite_mail_outbox.DeliveryInvalid, 0))
	abandoned := claim("abandoned")
	_, err = owner.Exec(ctx, "UPDATE kaname.invite_mail_delivery SET lease_until=now()-interval '1 minute' WHERE mail_id=$1", abandoned.ID)
	require.NoError(t, err)
	// Neither a stale replica nor another cleanup task may orphan stamps.
	tag, err := runtime.Exec(ctx, "DELETE FROM kaname.invite_mail_outbox WHERE event_type='mail.recovery.send'")
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected())
	sweep := func(want int64) {
		t.Helper()
		n, more, err := queue.SweepExpiredBearerLetters(ctx, 0, 10)
		require.NoError(t, err)
		require.Equal(t, want, n)
		require.False(t, more)
	}
	sweep(3)
	sweep(0)
	require.ErrorIs(t, queue.Finish(ctx, *abandoned, invite_mail_outbox.DeliveryAccepted, 0), invite_mail_outbox.ErrDeliveryClaimLost)
	var valid bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT m.payload ? 'code' AND m.sent_at IS NULL AND NOT d.terminal
		AND d.lease_token=$2 AND d.message_key=$3 FROM kaname.invite_mail_outbox m
		JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id WHERE m.id=$1`, held.ID, held.Token, held.MessageKey).Scan(&valid))
	require.True(t, valid)
	require.NoError(t, queue.Finish(ctx, *held, invite_mail_outbox.DeliveryAccepted, 0))
	sweep(1)
	require.NoError(t, owner.QueryRow(ctx, `SELECT sent_at IS NOT NULL AND NOT (payload ? 'code')
		AND NOT EXISTS (SELECT FROM kaname.invite_mail_delivery WHERE mail_id=$1)
		FROM kaname.invite_mail_outbox WHERE id=$1`, held.ID).Scan(&valid))
	require.True(t, valid, "SMTP receipt must outlive its bearer")
	var generation string
	require.NoError(t, owner.QueryRow(ctx, `UPDATE kaname.delivery_protocol
		SET generation=gen_random_uuid(),leased=false,pending=false WHERE singleton RETURNING generation::text`).Scan(&generation))
	for _, c := range []*invite_mail_outbox.DeliveryClaim{retry, terminal, abandoned} {
		reason := "recovery code no longer usable"
		if c == terminal {
			reason = "invalid mail intent"
		}
		require.NoError(t, owner.QueryRow(ctx, `SELECT NOT (m.payload ? 'code') AND m.last_error=$2 AND m.sent_at IS NULL
			AND m.attempt_count=3 AND d.terminal AND d.lease_until IS NULL AND d.lease_token IS NULL AND d.message_key=$3
			FROM kaname.invite_mail_outbox m JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
			WHERE m.id=$1`, c.ID, reason, c.MessageKey).Scan(&valid))
		require.True(t, valid)
		var review string
		require.NoError(t, owner.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&review))
		request := terminalMailArchiveRequest{mailID: c.ID, messageKey: c.MessageKey, generation: generation,
			relayDecision: "unknown_retire", reviewID: review}
		request.run(t, ctx, ownerDSN, "")
		request.run(t, ctx, ownerDSN, "")
	}
	var archived int
	require.NoError(t, owner.QueryRow(ctx, "SELECT count(*) FROM "+terminalMailArchive).Scan(&archived))
	require.Equal(t, 3, archived)
	_, err = provider.Down(ctx)
	require.NoError(t, err)
}
