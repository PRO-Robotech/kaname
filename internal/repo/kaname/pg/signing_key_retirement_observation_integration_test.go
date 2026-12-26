// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestSigningKey_RuntimeLegacyRemovalStopsAtObservationGrace(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	owner := replicaPool(t, ctx, dsn)
	runtime := signingRuntimePool(t, ctx, dsn)

	repo := kanamepg.NewSigningKeyRepo(runtime)
	ks := signingMaintenanceKeystore(t, repo)
	pending, err := ks.Generate(ctx)
	require.NoError(t, err)
	ready := seedKey(t, owner, "kaname-observed-historical", domain.SigningKeyRetired)
	ageObservedRetirement(t, ctx, owner, ready.KID)

	active := seedKey(t, owner, "kaname-active-cannot-remove", domain.SigningKeyActive)
	var insertedSeen, insertedXID *string
	require.NoError(t, runtime.QueryRow(ctx, `INSERT INTO kaname.token_signing_keys
		(kid, algorithm, state, public_key_pem, private_key_wrapped, created_at,not_after,retirement_seen_at,retirement_xid)
		VALUES ('kaname-forged-insert','ES256','PUBLISHED','probe','wrapped',clock_timestamp(),clock_timestamp()+interval '1 day',
			clock_timestamp()-interval '1 day','1'::xid8)
		RETURNING retirement_seen_at::text, retirement_xid::text`).Scan(&insertedSeen, &insertedXID))
	require.Nil(t, insertedSeen)
	require.Nil(t, insertedXID)
	require.NoError(t, repo.Compromise(ctx, "kaname-forged-insert"))
	tag, err := runtime.Exec(ctx, `UPDATE kaname.token_signing_keys SET state = 'REMOVED', removed_at = clock_timestamp()
		WHERE kid = $1`, active.KID)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected(), "защита БД действует даже без предиката RETIRED старой команды")
	require.Equal(t, domain.SigningKeyActive, mustSigningKey(t, ctx, repo, active.KID).State)

	// Старый процесс может передать ключ в RETIRED со своими часами. Его
	// собственная транзакция ещё не может наблюдать этот вывод как зафиксированный.
	const recordObservation = `UPDATE kaname.token_signing_keys SET retirement_seen_at = $2, retirement_xid = '1'::xid8
		WHERE kid = $1 AND state = 'RETIRED' AND retirement_seen_at IS NULL`
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	var serverNow time.Time
	var actualXID string
	require.NoError(t, tx.QueryRow(ctx, `SELECT clock_timestamp(), pg_current_xact_id()::text`).Scan(&serverNow, &actualXID))
	forged := serverNow.Add(-24 * time.Hour)
	retirement, err := tx.Begin(ctx)
	require.NoError(t, err)
	// Подстановка обеих отметок при выводе игнорируется, как при INSERT.
	var seen *time.Time
	var xid string
	require.NoError(t, retirement.QueryRow(ctx, `UPDATE kaname.token_signing_keys
		SET state = 'RETIRED', retired_at = $2, retirement_seen_at = $2, retirement_xid = '1'::xid8
		WHERE kid = $1 AND state = 'PUBLISHED' RETURNING retirement_seen_at, retirement_xid::text`, pending.KID, forged).Scan(&seen, &xid))
	require.Nil(t, seen)
	require.Equal(t, actualXID, xid)
	require.NoError(t, retirement.Rollback(ctx))
	retirement, err = tx.Begin(ctx)
	require.NoError(t, err)
	tag, err = retirement.Exec(ctx, `UPDATE kaname.token_signing_keys SET state = 'RETIRED', retired_at = $1
		WHERE kid = $2 AND state = 'PUBLISHED' RETURNING kid`, forged, pending.KID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "прежний SQL работает на расширенной схеме")
	tag, err = retirement.Exec(ctx, recordObservation, pending.KID, forged)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected(), "вложенная точка вывода не даёт отметить свою запись")
	require.NoError(t, retirement.Commit(ctx), "освобождение savepoint не фиксирует внешнюю транзакцию")
	require.NoError(t, tx.QueryRow(ctx, `UPDATE kaname.token_signing_keys SET retirement_xid = '1'::xid8
		WHERE kid = $1 RETURNING retirement_xid::text`, pending.KID).Scan(&xid))
	require.Equal(t, actualXID, xid, "внешний XID несменяем даже до COMMIT")
	tag, err = tx.Exec(ctx, recordObservation, pending.KID, forged)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected())
	require.NoError(t, tx.Commit(ctx))
	require.Nil(t, mustSigningKey(t, ctx, repo, pending.KID).RetirementSeenAt)

	const legacyRemove = `UPDATE kaname.token_signing_keys SET state = 'REMOVED', removed_at = $1
		WHERE kid = $2 AND state = 'RETIRED' RETURNING kid`
	tryLegacy := func(kid domain.KeyID, want int64) {
		t.Helper()
		tag, err := runtime.Exec(ctx, legacyRemove, serverNow.Add(24*time.Hour), kid)
		require.NoError(t, err)
		require.Equal(t, want, tag.RowsAffected())
	}
	tryLegacy(pending.KID, 0)

	// Старый и новый наблюдатели начинают одновременно на разных соединениях. Схема
	// выбирает один момент даже при произвольной отметке клиента.
	var before, after time.Time
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before))
	start := make(chan struct{})
	observedBy := make(chan error, 2)
	go func() {
		<-start
		_, err := runtime.Exec(ctx, recordObservation, pending.KID, forged)
		observedBy <- err
	}()
	go func() {
		<-start
		observedBy <- repo.ObserveRetirements(ctx)
	}()
	close(start)
	for range 2 {
		require.NoError(t, <-observedBy)
	}
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after))
	observed := mustSigningKey(t, ctx, repo, pending.KID).RetirementSeenAt
	require.NotNil(t, observed)
	require.False(t, observed.Before(before))
	require.False(t, observed.After(after))
	for _, candidate := range []*time.Time{&forged, nil} {
		tag, err = runtime.Exec(ctx, `UPDATE kaname.token_signing_keys
			SET retirement_seen_at = $2, retirement_xid = NULL WHERE kid = $1`, pending.KID, candidate)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.True(t, observed.Equal(*mustSigningKey(t, ctx, repo, pending.KID).RetirementSeenAt))
		require.NoError(t, runtime.QueryRow(ctx, `SELECT retirement_xid::text FROM kaname.token_signing_keys WHERE kid=$1`, pending.KID).Scan(&xid))
		require.Equal(t, actualXID, xid)
	}
	oldWrap, err := keywrap.New(make([]byte, keywrap.KeySize))
	require.NoError(t, err)
	nextWrap, err := keywrap.New(bytes.Repeat([]byte{1}, keywrap.KeySize))
	require.NoError(t, err)
	plain, err := oldWrap.Unwrap(mustSigningKey(t, ctx, repo, pending.KID).PrivateKeyWrapped)
	require.NoError(t, err)
	repacked, err := nextWrap.Wrap(plain)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, `UPDATE kaname.token_signing_keys SET private_key_wrapped = $2,
		retirement_seen_at = $3, retirement_xid = '1'::xid8 WHERE kid = $1`, pending.KID, repacked, forged)
	require.NoError(t, err)
	current := mustSigningKey(t, ctx, repo, pending.KID)
	decoded, err := nextWrap.Unwrap(current.PrivateKeyWrapped)
	require.NoError(t, err)
	require.True(t, bytes.Equal(plain, decoded), "перепакован тот же ключ")
	require.NotNil(t, current.RetirementSeenAt)
	require.True(t, observed.Equal(*current.RetirementSeenAt))
	require.NoError(t, runtime.QueryRow(ctx, `SELECT retirement_xid::text FROM kaname.token_signing_keys WHERE kid=$1`, pending.KID).Scan(&xid))
	require.Equal(t, actualXID, xid)

	tryLegacy(pending.KID, 0)
	readySeen := mustSigningKey(t, ctx, repo, ready.KID).RetirementSeenAt
	require.NotNil(t, readySeen)
	tryLegacy(ready.KID, 1)
	require.Equal(t, domain.SigningKeyRetired, mustSigningKey(t, ctx, repo, pending.KID).State)
	require.Equal(t, domain.SigningKeyRemoved, mustSigningKey(t, ctx, repo, ready.KID).State)
	firstClaim := seedKey(t, owner, "kaname-untrusted-first-claim", domain.SigningKeyRetired)
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before))
	tag, err = runtime.Exec(ctx, recordObservation, firstClaim.KID, forged)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after))
	var firstSeen time.Time
	require.NoError(t, runtime.QueryRow(ctx, `SELECT retirement_seen_at, retirement_xid::text FROM kaname.token_signing_keys
		WHERE kid=$1`, firstClaim.KID).Scan(&firstSeen, &xid))
	require.False(t, firstSeen.Before(before))
	require.False(t, firstSeen.After(after))
	require.NotEqual(t, "1", xid)
	tryLegacy(firstClaim.KID, 0)
	require.NoError(t, repo.Compromise(ctx, firstClaim.KID))
	for _, terminal := range []struct {
		kid  domain.KeyID
		seen time.Time
	}{
		{ready.KID, *readySeen},
		{firstClaim.KID, firstSeen},
	} {
		var oldXID string
		require.NoError(t, runtime.QueryRow(ctx, `SELECT retirement_xid::text FROM kaname.token_signing_keys WHERE kid=$1`, terminal.kid).Scan(&oldXID))
		var seen time.Time
		require.NoError(t, runtime.QueryRow(ctx, `UPDATE kaname.token_signing_keys
			SET retirement_seen_at=NULL, retirement_xid='1'::xid8, private_key_wrapped=$2
			WHERE kid=$1 RETURNING retirement_seen_at, retirement_xid::text`, terminal.kid, repacked).Scan(&seen, &xid))
		require.True(t, terminal.seen.Equal(seen), "терминальный статус сохраняет срок наблюдения")
		require.Equal(t, oldXID, xid)
	}

	rogue := seedKey(t, owner, "kaname-explicit-compromise", domain.SigningKeyRetired)
	// Компрометация ключа с NULL обходит ожидание штатного снятия.
	require.NoError(t, repo.Compromise(ctx, rogue.KID))
	require.Equal(t, domain.SigningKeyCompromised, mustSigningKey(t, ctx, repo, rogue.KID).State)
	set, err := ks.PublishedSet(ctx)
	require.NoError(t, err)
	require.Len(t, set, 2)
	require.ElementsMatch(t, []domain.KeyID{pending.KID, active.KID}, []domain.KeyID{set[0].KID, set[1].KID})
}

func TestSigningKey_ObservationDividesBatchesAndRecoversAfterBackendLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	pool := replicaPool(t, ctx, dsn)
	stalled := signingReplicaPool(t, ctx, dsn, "signing-probe-observation-loss", "UTC")
	first := kanamepg.NewSigningKeyRepo(stalled)
	second := kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn))
	const queued = 40
	_, err := pool.Exec(ctx, `INSERT INTO kaname.token_signing_keys
		(kid, algorithm, state, public_key_pem, private_key_wrapped, created_at, not_after, retired_at)
		SELECT 'kaname-watch-' || n, 'ES256', 'RETIRED', 'probe', 'wrapped',
		       statement_timestamp() - interval '2 days', statement_timestamp() + interval '2 days',
		       statement_timestamp() - interval '1 day'
		FROM generate_series(1, $1::int) AS n`, queued)
	require.NoError(t, err)
	ready := seedKey(t, pool, "kaname-ready-while-observing", domain.SigningKeyRetired)
	ageObservedRetirement(t, ctx, pool, ready.KID)

	_, err = pool.Exec(ctx, `CREATE FUNCTION kaname.probe_hold_observation() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('application_name') = 'signing-probe-observation-loss' THEN
				PERFORM pg_advisory_xact_lock(1282);
			END IF;
			RETURN NULL;
		END $$`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `CREATE TRIGGER probe_hold_observation AFTER UPDATE OF retirement_seen_at ON kaname.token_signing_keys
		FOR EACH STATEMENT EXECUTE FUNCTION kaname.probe_hold_observation()`)
	require.NoError(t, err)
	hold, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = hold.Rollback(context.Background()) }()
	_, err = hold.Exec(ctx, `SELECT pg_advisory_xact_lock(1282)`)
	require.NoError(t, err)

	inFlight := make(chan error, 1)
	go func() { inFlight <- first.ObserveRetirements(ctx) }()
	pid := awaitSigningKeyAdvisoryWait(t, ctx, pool)
	countObserved := func() int {
		t.Helper()
		var n int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.token_signing_keys
			WHERE kid LIKE 'kaname-watch-%' AND state = 'RETIRED' AND retirement_seen_at IS NOT NULL`).Scan(&n))
		return n
	}
	require.Zero(t, countObserved())

	parallelCtx, endParallel := context.WithTimeout(ctx, sceneWaitLimit)
	defer endParallel()
	require.NoError(t, second.ObserveRetirements(parallelCtx))
	require.Equal(t, 8, countObserved(), "другая реплика наблюдает только свободные строки")
	swept, err := second.Sweep(parallelCtx, time.Minute, tokenpolicy.KeyRemovalGrace)
	require.NoError(t, err)
	require.Len(t, swept, 1, "отдельная партия снимает созревший ключ при занятом наблюдении")
	require.Equal(t, ready.KID, swept[0].KID)

	var terminated bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT pg_terminate_backend($1, 5000)`, pid).Scan(&terminated))
	require.True(t, terminated)
	require.Error(t, <-inFlight)
	require.Equal(t, 8, countObserved(), "отметки потерянного соединения должны откатиться")
	require.NoError(t, hold.Rollback(ctx))
	require.NoError(t, second.ObserveRetirements(ctx))
	require.Equal(t, queued, countObserved())
	swept, err = second.Sweep(ctx, time.Minute, tokenpolicy.KeyRemovalGrace)
	require.NoError(t, err)
	require.Empty(t, swept, "очистка ждёт grace от наблюдения старых локальных дат")
}

func signingRuntimePool(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	control, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	login := activeActiveUpgradeCreateLogin(t, ctx, control, "keys")
	quoted := pgx.Identifier{login.name}.Sanitize()
	_, err = control.Exec(ctx, "GRANT USAGE ON SCHEMA kaname TO "+quoted)
	require.NoError(t, err)
	_, err = control.Exec(ctx, "GRANT SELECT, INSERT, UPDATE ON kaname.token_signing_keys TO "+quoted)
	require.NoError(t, err)
	_, err = control.Exec(ctx, "GRANT SELECT, UPDATE (singleton) ON kaname.delivery_protocol TO "+quoted)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := control.Exec(context.Background(), "DROP OWNED BY "+quoted)
		require.NoError(t, err)
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login.name, login.password
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(runtime.Close)
	var normalLogin bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT session_user = current_user AND current_user = $1
		AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole)
		FROM pg_roles WHERE rolname = current_user`, login.name).Scan(&normalLogin))
	require.True(t, normalLogin)
	_, err = runtime.Exec(ctx, `ALTER TABLE kaname.token_signing_keys DISABLE TRIGGER signing_retirement_observation`)
	var denied *pgconn.PgError
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code, "обычная роль не может отключить защиту")

	return runtime
}

func TestSigningKey_ObservationRetryKeepsTimestampAfterUnacknowledgedCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	owner := replicaPool(t, ctx, dsn)
	runtime := signingRuntimePool(t, ctx, dsn)
	repo := kanamepg.NewSigningKeyRepo(runtime)
	key := seedKey(t, owner, "kaname-ack-lost", domain.SigningKeyRetired)
	legacy, err := pgx.ConnectConfig(ctx, runtime.Config().ConnConfig.Copy())
	require.NoError(t, err)
	defer legacy.Close(context.Background())
	tx, err := legacy.Begin(ctx)
	require.NoError(t, err)
	tag, err := tx.Exec(ctx, `UPDATE kaname.token_signing_keys SET retirement_seen_at=clock_timestamp()
		WHERE kid=$1 AND state='RETIRED' AND retirement_seen_at IS NULL`, key.KID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.Nil(t, mustSigningKey(t, ctx, repo, key.KID).RetirementSeenAt)

	// Put COMMIT on the actual connection without reading any of its response.
	// A second connection proves durability before the first one is lost.
	frontend := legacy.PgConn().Frontend()
	frontend.SendQuery(&pgproto3.Query{String: "COMMIT"})
	require.NoError(t, frontend.Flush())
	var observed *time.Time
	require.Eventually(t, func() bool {
		err := runtime.QueryRow(ctx, `SELECT retirement_seen_at FROM kaname.token_signing_keys WHERE kid=$1`, key.KID).Scan(&observed)
		return err == nil && observed != nil
	}, sceneWaitLimit, 10*time.Millisecond)
	require.NoError(t, legacy.PgConn().Conn().Close())
	require.NoError(t, repo.ObserveRetirements(ctx))
	current := mustSigningKey(t, ctx, repo, key.KID)
	require.NotNil(t, current.RetirementSeenAt)
	require.True(t, current.RetirementSeenAt.Equal(*observed))
	changes, err := repo.Sweep(ctx, time.Minute, tokenpolicy.KeyRemovalGrace)
	require.NoError(t, err)
	require.Empty(t, changes)
}

func TestSigningKey_RemovalBoundariesUseDatabaseClockAndKeepLongerGrace(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	owner := replicaPool(t, ctx, dsn)
	runtime := signingRuntimePool(t, ctx, dsn)
	repo := kanamepg.NewSigningKeyRepo(runtime)
	legacy := seedKey(t, owner, "kaname-grace-legacy", domain.SigningKeyRetired)
	current := seedKey(t, owner, "kaname-grace-current", domain.SigningKeyRetired)
	const grace = tokenpolicy.KeyRemovalGrace
	// A single primary cutoff for both otherwise historical rows. No clock
	// in the running application is advanced for either operation.
	var boundary time.Time
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()+interval '3 seconds'`).Scan(&boundary))
	writeHistoricalSigningRows(t, ctx, owner, `UPDATE kaname.token_signing_keys
		SET created_at=$3::timestamptz-interval '2 days', retired_at=$3::timestamptz-interval '1 day', retirement_seen_at=$4
		WHERE kid IN ($1,$2)`, legacy.KID, current.KID, boundary, boundary.Add(-grace))
	const oldRemoveSQL = `UPDATE kaname.token_signing_keys SET state = 'REMOVED', removed_at = $1
		WHERE kid = $2 AND state = 'RETIRED' RETURNING kid`
	attemptOld := func(want int64) {
		t.Helper()
		tag, err := runtime.Exec(ctx, oldRemoveSQL, boundary.Add(24*time.Hour), legacy.KID)
		require.NoError(t, err)
		require.Equal(t, want, tag.RowsAffected())
	}
	attemptOld(0)
	changes, err := repo.Sweep(ctx, time.Minute, grace)
	require.NoError(t, err)
	require.Empty(t, changes)
	claimed := mustSigningKey(t, ctx, repo, current.KID)
	require.NotNil(t, claimed.RetirementSeenAt)
	var serverBefore time.Time
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&serverBefore))
	require.True(t, serverBefore.Before(boundary), "отрицательные вызовы дошли до БД до границы")

	// The legacy consumer takes its own qualifying row. The current consumer
	// then sees only its distinct qualifying row, even though both are due.
	require.Eventually(t, func() bool {
		var reached bool
		err := owner.QueryRow(ctx, `SELECT clock_timestamp()>=$1::timestamptz`, boundary).Scan(&reached)
		return err == nil && reached
	}, sceneWaitLimit, 5*time.Millisecond)
	attemptOld(1)
	changes, err = repo.Sweep(ctx, time.Minute, grace)
	require.NoError(t, err)
	require.Len(t, changes, 1)
	require.Equal(t, current.KID, changes[0].KID)
	attemptOld(0)
	changes, err = repo.Sweep(ctx, time.Minute, grace)
	require.NoError(t, err)
	require.Empty(t, changes)
	var serverAfter time.Time
	require.NoError(t, owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&serverAfter))
	for _, kid := range []domain.KeyID{legacy.KID, current.KID} {
		key := mustSigningKey(t, ctx, repo, kid)
		require.Equal(t, domain.SigningKeyRemoved, key.State)
		require.NotNil(t, key.RemovedAt)
		require.False(t, key.RemovedAt.Before(boundary))
		require.False(t, key.RemovedAt.After(serverAfter), "сдвиг отметки старого клиента заменён часами primary")
	}
	// Check the exact microsecond of the documented inclusive cutoff using
	// the same persisted greatest() input and PostgreSQL timestamp arithmetic.
	var preceding, exact bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT
		GREATEST(created_at,activated_at,retired_at,retirement_seen_at) <= $2::timestamptz - interval '1 microsecond' - ($3::bigint * interval '1 second'),
		GREATEST(created_at,activated_at,retired_at,retirement_seen_at) <= $2::timestamptz - ($3::bigint * interval '1 second')
		FROM kaname.token_signing_keys WHERE kid=$1`, current.KID, boundary, int64(grace/time.Second)).Scan(&preceding, &exact))
	require.False(t, preceding)
	require.True(t, exact)

	long := seedKey(t, owner, "kaname-grace-longer", domain.SigningKeyRetired)
	ageObservedRetirement(t, ctx, owner, long.KID)
	const longer = grace + 20*time.Minute
	changes, err = repo.Sweep(ctx, time.Minute, longer)
	require.NoError(t, err)
	require.Empty(t, changes)
	require.Equal(t, domain.SigningKeyRetired, mustSigningKey(t, ctx, repo, long.KID).State)
	writeHistoricalSigningRows(t, ctx, owner, `UPDATE kaname.token_signing_keys
		SET created_at=times.past, retired_at=times.past, retirement_seen_at=times.past
		FROM (SELECT clock_timestamp()-($2::bigint * interval '1 second') AS past) AS times
		WHERE kid = $1`, long.KID, int64((longer+time.Minute)/time.Second))
	changes, err = repo.Sweep(ctx, time.Minute, longer)
	require.NoError(t, err)
	require.Len(t, changes, 1)
	require.Equal(t, long.KID, changes[0].KID)
}
