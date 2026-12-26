// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// bearer_letter_sweep_integration_test.go — условие аудита поверхности к
// приёмке `access-beyond-login-needs-a-verified-address.md` (kaname#456):
// открытое значение кода в строке очереди писем снимается уборкой, когда код
// истёк, — и у недоставленного письма; строка с живым кодом остаётся. Уборка
// окон источника снимает только вышедшие окна.
package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"

	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
)

func TestRecoveryLetterSweepPreservesLiveObligations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	pool, err := coredb.NewPool(ctx, setupTestDB(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	runtime, _ := deliveryProtocolRuntime(t, ctx, pool)
	sweeper := invite_mail_outbox.NewDeliveryQueue(runtime, 3)
	var now time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now))
	emit := func(key string, deadline time.Time) int64 {
		t.Helper()
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		if deadline.IsZero() {
			require.NoError(t, invite_mail_outbox.EmitRecoveryTx(ctx, tx, key, "acc-x", key+"@example.invalid", "ABCDE-FGH12", 5*time.Minute))
		} else {
			require.NoError(t, invite_mail_outbox.EmitRecoveryUntilTx(ctx, tx, key, "acc-x", key+"@example.invalid", "ABCDE-FGH12", deadline))
		}
		var id int64
		require.NoError(t, tx.QueryRow(ctx, `SELECT id FROM invite_mail_outbox WHERE resource_id=$1`, key).Scan(&id))
		require.NoError(t, tx.Commit(ctx))
		return id
	}
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	live := emit("live", future)
	sent := emit("sent", future)
	dual := emit("dual", future)
	legacy := emit("legacy", time.Time{})
	withinGrace := emit("grace", now.Add(-time.Minute))
	expired := emit("expired", past)
	malformed := emit("malformed", future)
	_, err = pool.Exec(ctx, `UPDATE invite_mail_outbox SET
		created_at=CASE WHEN id=$1 THEN created_at ELSE clock_timestamp()-interval '2 hours' END,
		sent_at=CASE WHEN id=$2 THEN clock_timestamp() END,
		payload=CASE WHEN id=$3 THEN payload || '{"code_valid_minutes":1}'
		             WHEN id=$4 THEN payload || '{"code_expires_at":"2026-02-31T10:00:00Z","code_valid_minutes":1}'
		             WHEN id=$5 THEN payload || '{"code_valid_minutes":600}' ELSE payload END`,
		legacy, sent, dual, malformed, expired)
	require.NoError(t, err)
	check := func(want ...int64) {
		t.Helper()
		var ids []int64
		require.NoError(t, pool.QueryRow(ctx, `SELECT array_agg(id ORDER BY id) FROM invite_mail_outbox WHERE payload ? 'code'`).Scan(&ids))
		require.ElementsMatch(t, want, ids)
	}
	n, full, err := sweeper.SweepExpiredBearerLetters(ctx, 30*time.Minute, 100)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	require.False(t, full)
	check(live, sent, dual, legacy, withinGrace, malformed)
	n, _, err = sweeper.SweepExpiredBearerLetters(ctx, 0, 100)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	check(live, sent, dual, legacy, malformed)
	// A legacy replica still runs the relative-only DELETE during rollout.
	tag, err := runtime.Exec(ctx, `DELETE FROM invite_mail_outbox WHERE ctid IN (
		SELECT ctid FROM invite_mail_outbox WHERE event_type='mail.recovery.send'
		AND created_at + make_interval(mins => COALESCE((payload->>'code_valid_minutes')::int,0)) <= now()
		LIMIT 100)`)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected())
	check(live, sent, dual, legacy, malformed)
	// Even a corrupt explicit deadline must not retain an old SMTP receipt forever.
	badSent := emit("bad-sent", future)
	_, err = pool.Exec(ctx, `UPDATE invite_mail_outbox SET sent_at=now()-interval '7 days',
		payload=payload || '{"code_expires_at":null}' WHERE id=$1`, badSent)
	require.NoError(t, err)
	tag, err = runtime.Exec(ctx, `DELETE FROM invite_mail_outbox WHERE id=$1 AND sent_at IS NOT NULL`, badSent)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func TestBearerRetentionFollowsUnroundedCodeDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	ctx := t.Context()
	db, err := coredb.NewPool(ctx, setupTestDB(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, db)
	user := string(mustSeedUser(t, ctx, db, "unrounded"))
	runtime, _ := deliveryProtocolRuntime(t, ctx, db)
	q := invite_mail_outbox.NewDeliveryQueue(runtime, 3)
	const code, recipient = "ABCLD-OFG12", "recover@example.invalid"
	digest := string(domain.PresentedRecoveryCode(code).Digest())
	tx, err := db.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var issued, expires time.Time
	require.NoError(t, tx.QueryRow(ctx, "SELECT now()-interval '70 seconds',now()+interval '20 seconds'").Scan(&issued, &expires))
	for _, insert := range []string{
		`INSERT INTO recovery_codes(id,user_id,code_digest,issued_at,expires_at,created_at)
			VALUES ('rounded-recovery',$1,$2,$3,$4,$3)`,
		`INSERT INTO email_verification_codes(id,user_id,email,code_digest,issued_at,expires_at,created_at)
			VALUES ('rounded-verification',$1,'recover@example.invalid',$2,$3,$4,$3)`,
		`INSERT INTO email_change_codes(id,user_id,new_email,code_digest,issued_at,expires_at,created_at)
			VALUES ('rounded-change',$1,'recover@example.invalid',$2,$3,$4,$3)`,
	} {
		_, err = tx.Exec(ctx, insert, user, digest, issued, expires)
		require.NoError(t, err)
	}
	for _, send := range []func(context.Context, pgx.Tx, string, string, string, string, time.Duration) error{
		invite_mail_outbox.EmitRecoveryTx, invite_mail_outbox.EmitVerificationTx, invite_mail_outbox.EmitEmailChangeTx,
	} {
		require.NoError(t, send(ctx, tx, user, "acc-x", recipient, code, 90*time.Second))
	}
	_, err = tx.Exec(ctx, "UPDATE invite_mail_outbox SET created_at=$2 WHERE resource_id=$1", user, issued)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	var matched int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM invite_mail_outbox
		WHERE payload->>'code_valid_minutes'='1' AND created_at+interval '1 minute'<now()
		AND kaname.bearer_letter_deadline_v1(event_type,payload,resource_id,created_at)=created_at+interval '90 seconds'`).Scan(&matched))
	require.Equal(t, 3, matched)
	tag, err := runtime.Exec(ctx, `DELETE FROM invite_mail_outbox WHERE created_at+interval '1 minute'<now()`)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected())
	_, err = db.Exec(ctx, `INSERT INTO invite_mail_delivery(mail_id,available_at)
		SELECT id,now()+interval '5 minutes' FROM invite_mail_outbox`)
	require.NoError(t, err)
	n, _, err := q.SweepExpiredBearerLetters(ctx, 0, 10)
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM invite_mail_outbox m
		JOIN invite_mail_delivery d ON m.id=d.mail_id WHERE m.payload ? 'code' AND NOT d.terminal`).Scan(&matched))
	require.Equal(t, 3, matched)
}

func TestExpiredBearerLettersAreSweptEvenUndelivered(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	ctx := context.Background()
	pool, err := coredb.NewPool(ctx, setupTestDB(t))
	require.NoError(t, err)
	defer pool.Close()
	repo := kanamepg.NewHumanSessionRepo(pool)

	emit := func(user string, validFor time.Duration, age time.Duration) int64 {
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		require.NoError(t, invite_mail_outbox.EmitVerificationTx(ctx, tx, user, "acc-x", user+"@example.invalid", "ABCDE-FGH12", validFor))
		var id int64
		require.NoError(t, tx.QueryRow(ctx, `SELECT max(id) FROM invite_mail_outbox`).Scan(&id))
		_, err = tx.Exec(ctx, `UPDATE invite_mail_outbox SET created_at = now() - $2::interval WHERE id = $1`, id, age)
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))
		return id
	}
	expired := emit("usr-sweep-expired", 30*time.Minute, 31*time.Minute)
	live := emit("usr-sweep-live", 30*time.Minute, time.Minute)

	removed, _, err := invite_mail_outbox.NewDeliveryQueue(pool, 3).SweepExpiredBearerLetters(ctx, 0, 100)
	require.NoError(t, err)
	require.EqualValues(t, 1, removed, "снята ровно строка с истёкшим кодом")
	var left []int64
	rows, err := pool.Query(ctx, `SELECT id FROM invite_mail_outbox WHERE id IN ($1, $2)`, expired, live)
	require.NoError(t, err)
	for rows.Next() {
		var id int64
		require.NoError(t, rows.Scan(&id))
		left = append(left, id)
	}
	rows.Close()
	require.Equal(t, []int64{live}, left, "письмо с живым кодом остаётся; письмо с истёкшим снято и недоставленным")

	// Окна источника: вышедшее снимается, живое остаётся.
	_, err = pool.Exec(ctx, `INSERT INTO source_request_windows (lane, source, window_started_at, requests)
		VALUES ('registration', '198.51.100.1', now() - interval '2 hours', 3),
		       ('registration', '198.51.100.2', now(), 1)`)
	require.NoError(t, err)
	removed, _, err = repo.SweepAgedSourceWindows(ctx, time.Hour, 100)
	require.NoError(t, err)
	require.EqualValues(t, 1, removed, "снято вышедшее окно")
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM source_request_windows WHERE source = '198.51.100.2'`).Scan(&n))
	require.Equal(t, 1, n, "живое окно остаётся")
}
