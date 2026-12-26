// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/handler/jwksproxyhttp"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

func TestSigningKey_DatabaseClockPreservesLiveTokenAcrossReplicas(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	issuerPool := signingReplicaPool(t, ctx, dsn, "signing-probe-issuer", "Etc/GMT+12")
	readerPool := signingReplicaPool(t, ctx, dsn, "signing-probe-reader", "Pacific/Kiritimati")
	issuerRepo := kanamepg.NewSigningKeyRepo(issuerPool)
	readerRepo := kanamepg.NewSigningKeyRepo(readerPool)
	issuer := signingMaintenanceKeystore(t, issuerRepo)
	reader := signingMaintenanceKeystore(t, readerRepo)
	clock := kanamepg.NewSharedClock(issuerPool)
	before, err := clock.Now(ctx)
	require.NoError(t, err)
	require.NoError(t, issuer.EnsureSigningKey(ctx))
	first, err := issuerRepo.Active(ctx)
	require.NoError(t, err)
	after, err := clock.Now(ctx)
	require.NoError(t, err)
	require.False(t, first.CreatedAt.Before(before))
	require.False(t, first.CreatedAt.After(after))
	require.Equal(t, 48*time.Hour, first.NotAfter.Sub(first.CreatedAt))
	rotated, err := reader.RotateIfDue(ctx)
	require.NoError(t, err)
	require.False(t, rotated)

	installPromoteHold(t, ctx, issuerPool)
	holder, err := issuerPool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.Background()) }()
	_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, promoteHoldKey)
	require.NoError(t, err)
	_, err = issuerPool.Exec(ctx, `UPDATE kaname.token_signing_keys
		SET not_after = clock_timestamp() + interval '30 minutes' WHERE kid = $1`, first.KID)
	require.NoError(t, err)
	type handoverResult struct {
		rotated bool
		err     error
	}
	handover := make(chan handoverResult, 1)
	go func() {
		rotated, err := reader.RotateIfDue(ctx)
		handover <- handoverResult{rotated, err}
	}()
	pid := awaitSigningKeyAdvisoryWait(t, ctx, issuerPool)
	var statement string
	require.NoError(t, issuerPool.QueryRow(ctx, `SELECT lower(query) FROM pg_stat_activity WHERE pid = $1`, pid).Scan(&statement))
	require.Equal(t, "commit", statement, "барьер должен удерживать именно фиксацию передачи")
	require.NoError(t, issuer.ObserveRetirements(ctx))
	active, err := issuerRepo.Active(ctx)
	require.NoError(t, err)
	require.Equal(t, first.KID, active.KID)
	require.Nil(t, active.RetirementSeenAt)
	removed, err := issuer.SweepRemovable(ctx)
	require.NoError(t, err)
	require.Zero(t, removed)

	// Сначала проходит целая секунда, чтобы выпуск доказуемо был позже записи
	// retired_at. Задерживаем также ответ читателя уже после получения снимка.
	barrierAt, err := clock.Now(ctx)
	require.NoError(t, err)
	awaitSigningKeyNextSecond(t, ctx, issuerPool, barrierAt)
	signerCfg := tokensigner.SnapshotConfig{Issuer: contourIssuer, MaxTokenTTL: tokenpolicy.MaxTokenTTL, IssueTimeout: 3 * time.Second}
	const audience = "registry.kacho.local"
	req := tokensigner.Request{
		Subject: "sva-signing-key-probe", Audience: []string{audience}, TokenType: "at+jwt", TTL: tokenpolicy.MaxTokenTTL,
	}
	beforeCommitSigner, err := tokensigner.NewFromKeySnapshot(signerCfg, issuer)
	require.NoError(t, err)
	token, err := beforeCommitSigner.Sign(ctx, req)
	require.NoError(t, err)
	require.Equal(t, first.KID, token.KID, "старый ключ подписывает, пока COMMIT удерживается")
	preCommitJWKS := signingProbeJWKS(t, reader)
	var publicSet struct {
		Keys []json.RawMessage `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(preCommitJWKS), &publicSet))
	require.Len(t, publicSet.Keys, 2, "преемник уже опубликован рядом с прежним ACTIVE")
	parsed, err := parseSigningProbeJWT(t, preCommitJWKS, token, audience, token.IssuedAt)
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	gate := &signingKeySnapshotGate{ks: issuer, read: make(chan time.Time, 1), release: make(chan struct{})}
	signer, err := tokensigner.NewFromKeySnapshot(signerCfg, gate)
	require.NoError(t, err)
	type issueResult struct {
		token tokensigner.Token
		err   error
	}
	issued := make(chan issueResult, 1)
	go func() {
		delayedToken, err := signer.Sign(ctx, req)
		issued <- issueResult{delayedToken, err}
	}()
	var selectedAt time.Time
	select {
	case selectedAt = <-gate.read:
	case failed := <-issued:
		t.Fatalf("подписант не прочитал снимок: %v", failed.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.NoError(t, holder.Commit(ctx))
	completed := <-handover
	require.NoError(t, completed.err)
	require.True(t, completed.rotated)
	commitVisibleAt, err := clock.Now(ctx)
	require.NoError(t, err)
	replacement, err := issuerRepo.Active(ctx)
	require.NoError(t, err)
	require.NotEqual(t, first.KID, replacement.KID)

	retired, err := issuerRepo.Get(ctx, first.KID)
	require.NoError(t, err)
	require.Equal(t, domain.SigningKeyRetired, retired.State)
	require.NotNil(t, retired.RetiredAt)
	require.Nil(t, retired.RetirementSeenAt)
	require.NoError(t, reader.ObserveRetirements(ctx))
	observed := mustSigningKey(t, ctx, readerRepo, first.KID).RetirementSeenAt
	require.NotNil(t, observed)
	require.False(t, observed.Before(commitVisibleAt), "отметка ставится после подтверждённого COMMIT")
	require.True(t, observed.After(selectedAt), "отметка наблюдения позже последнего выбора старого ключа")
	awaitSigningKeyNextSecond(t, ctx, issuerPool, selectedAt)
	close(gate.release)
	result := <-issued
	require.NoError(t, result.err)
	require.Equal(t, first.KID, result.token.KID, "снимок старого ACTIVE был прочитан до фиксации")
	require.True(t, token.IssuedAt.After(*retired.RetiredAt), "PRE-COMMIT retired_at предшествует выпуску")
	require.True(t, result.token.IssuedAt.Equal(selectedAt.Truncate(time.Second)), "задержка получения результата не сдвигает iat")
	require.Equal(t, tokenpolicy.MaxTokenTTL, result.token.ExpiresAt.Sub(result.token.IssuedAt))
	require.Equal(t, tokenpolicy.MaxTokenTTL, token.ExpiresAt.Sub(token.IssuedAt))

	// Настенные часы старых процессов расходятся на 26 часов. Отсрочку
	// проверяют по времени PostgreSQL после наблюдения вывода.
	var slowLocal, fastLocal time.Time
	const localAsUTC = `SELECT clock_timestamp()::timestamp AT TIME ZONE 'UTC'`
	require.NoError(t, issuerPool.QueryRow(ctx, localAsUTC).Scan(&slowLocal))
	require.NoError(t, readerPool.QueryRow(ctx, localAsUTC).Scan(&fastLocal))
	require.Greater(t, fastLocal.Sub(slowLocal), tokenpolicy.KeyRemovalGrace)
	require.True(t, fastLocal.After(observed.Add(tokenpolicy.KeyRemovalGrace)))
	removed, err = reader.SweepRemovable(ctx)
	require.NoError(t, err)
	require.Zero(t, removed)

	body := signingProbeJWKS(t, reader)
	require.Contains(t, body, string(replacement.KID))
	parsed, err = parseSigningProbeJWT(t, body, token, audience, token.ExpiresAt.Add(-time.Second))
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	issuedAt, err := parsed.Claims.GetIssuedAt()
	require.NoError(t, err)
	expiresAt, err := parsed.Claims.GetExpirationTime()
	require.NoError(t, err)
	require.True(t, issuedAt.Time.Equal(token.IssuedAt))
	require.True(t, expiresAt.Time.Equal(token.ExpiresAt))
	_, err = parseSigningProbeJWT(t, body, token, audience, token.ExpiresAt.Add(tokenpolicy.ClockSkew+time.Second))
	require.ErrorIs(t, err, jwt.ErrTokenExpired)

	// Удаляем другой, исторический ключ. История ключа проверенного JWT
	// остаётся фактической на протяжении всей пробы.
	historical := seedKey(t, issuerPool, "kaname-key-historical", domain.SigningKeyRetired)
	ageObservedRetirement(t, ctx, issuerPool, historical.KID)
	removed, err = reader.SweepRemovable(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, removed)
	body = signingProbeJWKS(t, reader)
	require.NotContains(t, body, string(historical.KID))
	require.Contains(t, body, string(first.KID))
	require.Contains(t, body, string(replacement.KID))
}

func signingProbeJWKS(t *testing.T, keys *signingkeys.Keystore) string {
	t.Helper()
	response := httptest.NewRecorder()
	keySet := jwksproxyhttp.NewKeySetHandler(jwksproxyhttp.KeySetConfig{Source: keys})
	keySet.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/keys", nil))
	require.Equal(t, http.StatusOK, response.Code)
	return response.Body.String()
}

func parseSigningProbeJWT(t *testing.T, document string, token tokensigner.Token, audience string, at time.Time) (*jwt.Token, error) {
	t.Helper()
	publicKey := publicKeyFromKeySet(t, document, string(token.KID))
	return jwt.Parse(token.Token, func(*jwt.Token) (any, error) { return publicKey, nil },
		jwt.WithValidMethods(tokenpolicy.Algorithms()), jwt.WithIssuer(contourIssuer), jwt.WithAudience(audience),
		jwt.WithExpirationRequired(), jwt.WithLeeway(tokenpolicy.ClockSkew), jwt.WithTimeFunc(func() time.Time { return at }))
}

type signingKeySnapshotGate struct {
	ks      *signingkeys.Keystore
	read    chan time.Time
	release chan struct{}
}

func (g *signingKeySnapshotGate) ActiveSigningSnapshot(ctx context.Context) (tokensigner.SigningSnapshot, error) {
	snapshot, err := g.ks.ActiveSigningSnapshot(ctx)
	if err != nil {
		return tokensigner.SigningSnapshot{}, err
	}
	g.read <- snapshot.TakenAt
	select {
	case <-g.release:
		return snapshot, nil
	case <-ctx.Done():
		return tokensigner.SigningSnapshot{}, ctx.Err()
	}
}

func (g *signingKeySnapshotGate) CheckSigningKey(ctx context.Context, kid domain.KeyID) error {
	return g.ks.CheckSigningKey(ctx, kid)
}

func awaitSigningKeyNextSecond(t *testing.T, ctx context.Context, pool *pgxpool.Pool, after time.Time) {
	t.Helper()
	require.Eventually(t, func() bool {
		var next bool
		err := pool.QueryRow(ctx, `SELECT date_trunc('second', clock_timestamp()) > date_trunc('second', $1::timestamptz)`, after).Scan(&next)
		return err == nil && next
	}, sceneWaitLimit, 10*time.Millisecond, "часы БД должны достичь следующей секунды")
}

func TestSigningKey_DueHandoverRechecksDeadlineAfterRowWait(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	pool := replicaPool(t, ctx, dsn)
	repo := kanamepg.NewSigningKeyRepo(pool)
	neighbor := kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn))
	ks := signingMaintenanceKeystore(t, repo)
	require.NoError(t, ks.EnsureSigningKey(ctx))
	first, err := repo.Active(ctx)
	require.NoError(t, err)
	next, err := ks.Generate(ctx)
	require.NoError(t, err)
	const lead = time.Hour
	setDue := func() {
		t.Helper()
		_, err := pool.Exec(ctx, `UPDATE kaname.token_signing_keys
			SET not_after = clock_timestamp() + interval '30 minutes' WHERE kid = $1`, first.KID)
		require.NoError(t, err)
	}
	setDue()

	// Сосед уже увидел, что пора. Если момент ротации изменён до появления
	// блокировки у него, передача старого решения должна откатиться целиком.
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	var holderPID int
	require.NoError(t, tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID))
	_, err = tx.Exec(ctx, `UPDATE kaname.token_signing_keys
		SET not_after = clock_timestamp() + interval '2 hours' WHERE kid = $1`, first.KID)
	require.NoError(t, err)
	candidate, err := neighbor.RotationCandidate(ctx, lead)
	require.NoError(t, err)
	require.Equal(t, first.KID, candidate)

	type outcome struct {
		when time.Time
		err  error
	}
	startHandover := func() <-chan outcome {
		done := make(chan outcome, 1)
		go func() {
			at, err := neighbor.ReplaceActive(ctx, next.KID, candidate, lead)
			done <- outcome{at, err}
		}()
		return done
	}
	done := startHandover()
	awaitSigningKeyRowWait(t, ctx, pool, holderPID)
	require.NoError(t, tx.Commit(ctx))
	require.ErrorIs(t, (<-done).err, iamerr.ErrFailedPrecondition)
	require.Equal(t, first.KID, activeKID(t, pool))
	key, err := repo.Get(ctx, next.KID)
	require.NoError(t, err)
	require.Equal(t, domain.SigningKeyPublished, key.State)

	// Срок снова наступил. При ожидании кандидата прежний ключ продолжает
	// подписывать. Штамп, от которого идёт отсрочка, обязан быть позже ожидания.
	setDue()
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx2.Rollback(context.Background()) }()
	require.NoError(t, tx2.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID))
	_, err = tx2.Exec(ctx, `SELECT kid FROM kaname.token_signing_keys WHERE kid = $1 FOR UPDATE`, next.KID)
	require.NoError(t, err)
	done = startHandover()
	awaitSigningKeyRowWait(t, ctx, pool, holderPID)
	require.Equal(t, first.KID, activeKID(t, pool))
	var beforeRelease time.Time
	require.NoError(t, tx2.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&beforeRelease))
	require.NoError(t, tx2.Commit(ctx))
	landed := <-done
	require.NoError(t, landed.err)
	require.False(t, landed.when.Before(beforeRelease))
	require.Equal(t, next.KID, activeKID(t, pool))
}

func TestSigningKey_SweepDividesBatchesAndRecoversAfterBackendLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*sceneWaitLimit)
	defer cancel()
	pool := replicaPool(t, ctx, dsn)
	broken := signingReplicaPool(t, ctx, dsn, "signing-probe-sweep-loss", "UTC")
	first := signingMaintenanceKeystore(t, kanamepg.NewSigningKeyRepo(broken))
	second := signingMaintenanceKeystore(t, kanamepg.NewSigningKeyRepo(replicaPool(t, ctx, dsn)))

	const queued = 40
	writeHistoricalSigningRows(t, ctx, pool, `INSERT INTO kaname.token_signing_keys
		(kid, algorithm, state, public_key_pem, private_key_wrapped, created_at, not_after, retired_at, retirement_seen_at)
		SELECT 'kaname-sweep-' || n, 'ES256', 'RETIRED', 'probe', 'wrapped',
		       statement_timestamp() - interval '2 days', statement_timestamp() + interval '2 days', dates.past, dates.past
		FROM generate_series(1, $1::int) AS n
		CROSS JOIN (SELECT statement_timestamp() - ($2::double precision * interval '1 second') AS past) AS dates`,
		queued, (tokenpolicy.KeyRemovalGrace + time.Minute).Seconds())
	_, err := pool.Exec(ctx, `CREATE FUNCTION kaname.probe_hold_sweep_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF current_setting('application_name') = 'signing-probe-sweep-loss' THEN
				PERFORM pg_advisory_xact_lock(1282);
			END IF;
			RETURN NULL;
		END $$`)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `CREATE TRIGGER probe_hold_sweep_commit AFTER UPDATE ON kaname.token_signing_keys
		FOR EACH STATEMENT EXECUTE FUNCTION kaname.probe_hold_sweep_commit()`)
	require.NoError(t, err)
	hold, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = hold.Rollback(context.Background()) }()
	_, err = hold.Exec(ctx, `SELECT pg_advisory_xact_lock(1282)`)
	require.NoError(t, err)

	failed := make(chan error, 1)
	go func() {
		_, err := first.SweepRemovable(ctx)
		failed <- err
	}()
	pid := awaitSigningKeyAdvisoryWait(t, ctx, pool)
	require.Equal(t, queued, signingKeyStates(t, pool)[domain.SigningKeyRetired], "первая партия ещё не зафиксирована")

	parallelCtx, stopParallel := context.WithTimeout(ctx, sceneWaitLimit)
	defer stopParallel()
	removed, err := second.SweepRemovable(parallelCtx)
	require.NoError(t, err)
	require.Equal(t, 8, removed, "сосед снимает свободные строки пока первая партия из 32 занята")
	var terminated bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT pg_terminate_backend($1, 5000)`, pid).Scan(&terminated))
	require.True(t, terminated)
	require.Error(t, <-failed)
	require.Zero(t, first.Stats().Sweeps)
	require.Zero(t, first.Stats().Removed)
	require.Equal(t, 32, signingKeyStates(t, pool)[domain.SigningKeyRetired], "потеря соединения откатила только свою партию")
	require.NoError(t, hold.Rollback(ctx))

	removed, err = second.SweepRemovable(ctx)
	require.NoError(t, err)
	require.Equal(t, queued-8, removed)
	removed, err = first.SweepRemovable(ctx)
	require.NoError(t, err)
	require.Zero(t, removed)
	require.Equal(t, queued, signingKeyStates(t, pool)[domain.SigningKeyRemoved])
}

func mustSigningKey(t *testing.T, ctx context.Context, repo *kanamepg.SigningKeyRepo, kid domain.KeyID) domain.SigningKeyRecord {
	t.Helper()
	key, err := repo.Get(ctx, kid)
	require.NoError(t, err)
	return key
}

func ageObservedRetirement(t *testing.T, ctx context.Context, pool *pgxpool.Pool, kid domain.KeyID) {
	t.Helper()
	writeHistoricalSigningRows(t, ctx, pool, `UPDATE kaname.token_signing_keys
		SET created_at = dates.past, retired_at = dates.past, retirement_seen_at = dates.past,
		    activated_at = CASE WHEN activated_at IS NOT NULL THEN dates.past END
		FROM (SELECT clock_timestamp() - ($2::double precision * interval '1 second') AS past) AS dates
		WHERE kid = $1 AND state = 'RETIRED'`, kid, (tokenpolicy.KeyRemovalGrace + time.Minute).Seconds())
}

// writeHistoricalSigningRows loads dated fixture history under the database owner.
// The guard is enabled again in the same transaction before any replica reads it.
func writeHistoricalSigningRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, q string, args ...any) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(ctx, `ALTER TABLE kaname.token_signing_keys DISABLE TRIGGER signing_retirement_observation`)
	require.NoError(t, err)
	tag, err := tx.Exec(ctx, q, args...)
	require.NoError(t, err)
	require.Positive(t, tag.RowsAffected())
	_, err = tx.Exec(ctx, `ALTER TABLE kaname.token_signing_keys ENABLE TRIGGER signing_retirement_observation`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	var enabled string
	require.NoError(t, pool.QueryRow(ctx, `SELECT tgenabled FROM pg_trigger
		WHERE tgrelid = 'kaname.token_signing_keys'::regclass AND tgname = 'signing_retirement_observation'`).Scan(&enabled))
	require.Equal(t, "O", enabled)
}

func signingReplicaPool(t *testing.T, ctx context.Context, dsn, application, zone string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.RuntimeParams["application_name"] = application
	cfg.ConnConfig.RuntimeParams["TimeZone"] = zone
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	return pool
}

func awaitSigningKeyRowWait(t *testing.T, ctx context.Context, pool *pgxpool.Pool, holderPID int) {
	t.Helper()
	require.Eventually(t, func() bool {
		var blocked bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
		)`, holderPID).Scan(&blocked)
		return err == nil && blocked
	}, sceneWaitLimit, 20*time.Millisecond, "передача не достигла заблокированной строки")
}
