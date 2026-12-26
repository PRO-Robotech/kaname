// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/retention"
	pg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type independentRetentionCase struct {
	table, key, seed string
	predicate        string
	grace            time.Duration
	users, sessions  bool
	sweep            func(*pgxpool.Pool) retention.SweepFunc
}

// The first three fixtures are eligible, ordered from oldest to youngest.
// The last two exercise the subject's own liveness or retention guards.
const independentRetentionRows = `
	WITH fixtures AS (
		SELECT label, uid, sid, slot, slot <= 3 AS aged,
		       now() - interval '2 hours' - (4 - slot) * interval '15 minutes' AS old_at
		  FROM unnest($1::text[], $2::text[], $3::text[]) WITH ORDINALITY f(label, uid, sid, slot)
	)
`

func TestIndependentRetentionSweepSkipsLockedAndRecoversAfterRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	const grace = 30 * time.Minute
	cases := []independentRetentionCase{
		{
			table: "login_failures", key: "key", grace: grace,
			seed: `INSERT INTO login_failures (scope, key, failed_at)
				SELECT 'source', label, CASE WHEN aged THEN old_at ELSE now() END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewHumanSessionRepo(pool).SweepAgedFailures
			},
		},
		{
			table: "user_login_methods", key: "user_id", grace: grace, users: true,
			predicate: "kind = 'totp'",
			seed: `INSERT INTO user_login_methods (user_id, kind, verifier, state, created_at)
				SELECT uid, 'totp', 'fixture', CASE WHEN slot = 5 THEN 'active' ELSE 'pending' END,
				       CASE WHEN slot = 4 THEN now() ELSE old_at END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewLoginMethodRepo(pool).SweepExpiredEnrollments
			},
		},
		{
			table: "access_key_challenges", key: "rtrim(convert_from(challenge, 'UTF8'), '-')", grace: grace, users: true,
			seed: `INSERT INTO access_key_challenges (challenge, user_id, purpose, issued_at, expires_at, consumed_at)
				SELECT convert_to(rpad(label, 32, '-'), 'UTF8'), uid, 'assertion',
				       CASE WHEN aged THEN old_at - interval '10 minutes' ELSE now() - interval '2 minutes' END,
				       CASE WHEN aged THEN old_at WHEN slot = 4 THEN now() - interval '1 minute'
				            ELSE now() + interval '10 minutes' END, CASE WHEN slot = 5 THEN now() END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewAccessKeyRepo(pool).SweepUnservableChallenges
			},
		},
		{
			table: "access_key_login_challenges", key: "form_context",
			seed: `INSERT INTO access_key_login_challenges (challenge, form_context, issued_at, expires_at, consumed_at)
				SELECT convert_to(rpad(label, 32, '-'), 'UTF8'), label, old_at - interval '10 minutes',
				       CASE WHEN slot <= 2 THEN old_at ELSE now() + interval '10 minutes' END,
				       CASE WHEN slot = 3 THEN old_at END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewAccessKeyLoginRepo(pool, pg.NewAccessKeyRepo(pool)).SweepUnservableLoginChallenges
			},
		},
		{
			table: "access_key_step_up_challenges", key: "rtrim(convert_from(challenge, 'UTF8'), '-')", grace: grace, sessions: true,
			seed: `INSERT INTO access_key_step_up_challenges (challenge, session_id, issued_at, expires_at, consumed_at)
				SELECT convert_to(rpad(label, 32, '-'), 'UTF8'), sid,
				       CASE WHEN aged THEN old_at - interval '10 minutes' ELSE now() - interval '2 minutes' END,
				       CASE WHEN aged THEN old_at WHEN slot = 4 THEN now() - interval '1 minute'
				            ELSE now() + interval '10 minutes' END, CASE WHEN slot = 5 THEN now() END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewAccessKeyStepUpRepo(pool, pg.NewAccessKeyRepo(pool)).SweepUnservableStepUpChallenges
			},
		},
		{
			table: "email_verification_codes", key: "id", grace: grace, users: true,
			seed: `INSERT INTO email_verification_codes (id, user_id, email, code_digest, issued_at, expires_at, consumed_at)
				SELECT label, uid, 'verify@example.invalid', md5(label) || md5(label),
				       CASE WHEN slot = 5 THEN now() - interval '2 minutes' ELSE old_at - interval '10 minutes' END,
				       CASE WHEN aged THEN old_at ELSE now() + interval '10 minutes' END,
				       CASE WHEN slot = 5 THEN now() END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewHumanSessionRepo(pool).SweepUnservableVerificationCodes
			},
		},
		{
			table: "email_change_codes", key: "id", grace: grace, users: true,
			seed: `INSERT INTO email_change_codes (id, user_id, new_email, code_digest, issued_at, expires_at, superseded_at)
				SELECT label, uid, 'change@example.invalid', md5(label) || md5(label),
				       CASE WHEN slot = 5 THEN now() - interval '2 minutes' ELSE old_at - interval '10 minutes' END,
				       CASE WHEN aged THEN old_at ELSE now() + interval '10 minutes' END,
				       CASE WHEN slot = 5 THEN now() END FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewHumanSessionRepo(pool).SweepUnservableEmailChangeCodes
			},
		},
		{
			table: "source_request_windows", key: "source", grace: grace,
			seed: `INSERT INTO source_request_windows (lane, source, window_started_at, requests)
				SELECT 'registration', label, CASE WHEN aged THEN old_at ELSE now() END, 3 FROM fixtures`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewHumanSessionRepo(pool).SweepAgedSourceWindows
			},
		},
		{
			table: "invite_mail_outbox", key: "resource_id", grace: grace,
			seed: `INSERT INTO invite_mail_outbox (event_type, resource_id, payload, created_at)
				SELECT 'mail.recovery.send', label, jsonb_build_object(
					'to', 'recover@example.invalid', 'code', 'ABCDE-FGH12',
					'code_expires_at', CASE WHEN aged THEN old_at WHEN slot=4 THEN now()-interval '1 minute'
						ELSE now()+interval '1 hour' END), old_at-interval '10 minutes'
				FROM fixtures ORDER BY slot`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return invite_mail_outbox.NewDeliveryQueue(pool, 3).SweepExpiredBearerLetters
			},
		},
		{
			table: "provider_compensation_outbox", key: "resource_id", grace: grace,
			seed: `INSERT INTO provider_compensation_outbox (event_type, payload, resource_id, created_at, sent_at, attempt_count)
				SELECT 'provider.oauth_client.delete', jsonb_build_object('client_id', label), label,
				       old_at - interval '10 minutes', CASE WHEN aged THEN old_at WHEN slot = 4 THEN now() END,
				       CASE WHEN slot = 5 THEN 10 ELSE 1 END FROM fixtures ORDER BY slot`,
			sweep: func(pool *pgxpool.Pool) retention.SweepFunc {
				return pg.NewProviderCompensationSweeper(pool).SweepDeliveredCompensations
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.table, func(t *testing.T) {
			testIndependentRetentionContention(t, tc)
		})
	}
}

func testIndependentRetentionContention(t *testing.T, tc independentRetentionCase) {
	t.Helper()
	ctx := context.Background()
	db, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, db)

	labels := []string{"a-busy", "b-free", "c-free", "d-keep", "e-keep"}
	users := make([]string, len(labels))
	sessions := make([]string, len(labels))
	if tc.users {
		for i, label := range labels {
			users[i] = string(mustSeedUser(t, ctx, db, label))
		}
	}
	if tc.sessions {
		user := mustSeedUser(t, ctx, db, "step-up-retention")
		for i, label := range labels {
			session := hsSession(user, label, time.Now().UTC())
			hsIssue(t, pg.NewHumanSessionRepo(db), session)
			sessions[i] = string(session.ID)
		}
	}
	// The enrollment query orders by user ID. Hold its first candidate as well.
	keys := labels
	if tc.key == "user_id" {
		slices.Sort(users)
		keys = users
	}
	_, err = db.Exec(ctx, independentRetentionRows+tc.seed, labels, users, sessions)
	require.NoError(t, err)
	table := "kaname." + tc.table
	query := "SELECT " + tc.key + " FROM " + table + " WHERE TRUE"
	if tc.predicate != "" {
		query += " AND " + tc.predicate
	}
	requireIndependentRetentionRows(t, ctx, db, query, keys)

	// Pause A at the commit of its first delete. B must commit another
	// candidate before the barrier opens. A transaction-wide global lock
	// between sweepers would prevent that even with SKIP LOCKED on rows.
	_, err = db.Exec(ctx, `
		CREATE FUNCTION kaname.test_retention_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			CASE current_setting('kaname_test.retention_commit', true)
				WHEN 'wait' THEN PERFORM pg_advisory_xact_lock(-1282, 10);
				WHEN 'reject' THEN RAISE EXCEPTION 'retention commit rejected by test' USING ERRCODE = 'KRT01';
				ELSE NULL;
			END CASE;
			RETURN NULL;
		END $$;
		CREATE CONSTRAINT TRIGGER test_retention_commit AFTER DELETE ON `+table+`
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname.test_retention_commit()`)
	require.NoError(t, err)
	holder, err := db.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(ctx) }()
	var heldKey string
	require.NoError(t, holder.QueryRow(ctx, query+" AND "+tc.key+" = $1 FOR UPDATE", keys[0]).Scan(&heldKey))
	require.Equal(t, keys[0], heldKey)

	runtime, _ := deliveryProtocolRuntime(t, ctx, db)
	config := runtime.Config()
	config.MaxConns = 1
	workerA, err := pgxpool.NewWithConfig(ctx, config.Copy())
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, workerA)
	workerB, err := pgxpool.NewWithConfig(ctx, config.Copy())
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, workerB)

	gate, err := db.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = gate.Rollback(ctx) }()
	_, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock(-1282, 10)")
	require.NoError(t, err)
	_, err = workerA.Exec(ctx, "SET kaname_test.retention_commit = 'wait'")
	require.NoError(t, err)
	type result struct {
		removed int64
		full    bool
		err     error
	}
	raceCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan result, 1)
	go func() {
		n, full, err := tc.sweep(workerA)(raceCtx, tc.grace, 1)
		done <- result{n, full, err}
	}()
	waiting := false
	for !waiting {
		select {
		case early := <-done:
			t.Fatalf("first sweep missed its commit barrier: %+v", early)
		case <-raceCtx.Done():
			t.Fatal("first sweep could not reach commit while the oldest row was locked")
		case <-time.After(10 * time.Millisecond):
		}
		require.NoError(t, gate.QueryRow(raceCtx, `SELECT EXISTS (
			SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			  AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting))
	}
	n, full, err := tc.sweep(workerB)(raceCtx, tc.grace, 1)
	require.NoError(t, err, "second worker must commit before the first")
	require.EqualValues(t, 1, n)
	require.True(t, full)
	require.NoError(t, gate.Rollback(ctx))
	first := <-done
	require.NoError(t, first.err)
	require.EqualValues(t, 1, first.removed)
	require.True(t, first.full)
	kept := keys[3:]
	requireIndependentRetentionRows(t, ctx, db, query, append([]string{keys[0]}, kept...))
	n, full, err = tc.sweep(workerB)(raceCtx, tc.grace, 1)
	require.NoError(t, err)
	require.Zero(t, n)
	require.False(t, full)
	require.NoError(t, holder.Rollback(ctx))

	// Fail after the real DELETE has run, at implicit COMMIT on just worker A.
	_, err = workerA.Exec(ctx, `SET kaname_test.retention_commit = 'reject'`)
	require.NoError(t, err)
	n, full, err = tc.sweep(workerA)(ctx, tc.grace, 1)
	require.ErrorContains(t, err, "KRT01", "the deferred error must roll back the delete")
	require.Zero(t, n)
	require.False(t, full)
	requireIndependentRetentionRows(t, ctx, db, query, append([]string{keys[0]}, kept...))

	n, full, err = tc.sweep(workerB)(ctx, tc.grace, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	require.True(t, full)
	requireIndependentRetentionRows(t, ctx, db, query, kept)

	n, full, err = tc.sweep(workerB)(ctx, tc.grace, 1)
	require.NoError(t, err)
	require.Zero(t, n)
	require.False(t, full)
	requireIndependentRetentionRows(t, ctx, db, query, kept)
}

func requireIndependentRetentionRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, want []string) {
	t.Helper()
	rows, err := pool.Query(ctx, query)
	require.NoError(t, err)
	defer rows.Close()
	var present []string
	for rows.Next() {
		var value string
		require.NoError(t, rows.Scan(&value))
		present = append(present, value)
	}
	require.NoError(t, rows.Err())
	require.ElementsMatch(t, want, present)
}
