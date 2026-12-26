// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/oauthquota"
)

const quotaMigration = 20261226080000

type quotaQueryCountKey struct{}

type quotaQueryTracer struct{}

func (quotaQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	if count, ok := ctx.Value(quotaQueryCountKey{}).(*atomic.Int64); ok {
		count.Add(1)
	}
	return ctx
}

func (quotaQueryTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type quotaNode struct {
	pool   *pgxpool.Pool
	store  *oauthquota.Store
	client *oauthquota.Pace
	auth   *oauthquota.Pace
	proofs *oauthquota.FailedProofs
}

func newQuotaNode(t *testing.T, ctx context.Context, dsn string) quotaNode {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.MaxConns = 4
	cfg.ConnConfig.Tracer = quotaQueryTracer{}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	store, err := oauthquota.Open(ctx, pool, 3*time.Second, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	client, err := store.ClientPace(5)
	require.NoError(t, err)
	auth, err := store.AuthorizePace(10)
	require.NoError(t, err)
	proofs, err := store.FailedProofs(50, 15*time.Minute)
	require.NoError(t, err)
	return quotaNode{pool: pool, store: store, client: client, auth: auth, proofs: proofs}
}

func spendQuota(t *testing.T, ctx context.Context, pace *oauthquota.Pace, key string) func() {
	t.Helper()
	refund, wait, ok, err := pace.ReserveContext(ctx, key)
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, wait)
	require.NotNil(t, refund)
	return refund
}

func requirePaceExhausted(t *testing.T, ctx context.Context, pace *oauthquota.Pace, key string) {
	t.Helper()
	refund, wait, ok, err := pace.ReserveContext(ctx, key)
	require.NoError(t, err)
	require.False(t, ok)
	require.Nil(t, refund)
	require.Positive(t, wait)
	require.LessOrEqual(t, wait, time.Second/time.Duration(pace.PerSecond()))
}

func exerciseQuotaBurst(t *testing.T, ctx context.Context, pool *pgxpool.Pool, axis int, key string, peers []*oauthquota.Pace) {
	t.Helper()
	spendQuota(t, ctx, peers[0], key)
	// Freeze refill for the count proof even if a test runner is descheduled.
	// The state models a DB clock moving backwards, so refill resumes when
	// the database clock reaches touched_at again.
	_, err := pool.Exec(ctx, `UPDATE kaname.oauth_quota_pace SET tokens=$1,
		touched_at=clock_timestamp()+interval '1 minute',
		expires_at=clock_timestamp()+interval '61 seconds' WHERE axis=$2`, peers[0].PerSecond(), axis)
	require.NoError(t, err)
	type result struct {
		wait time.Duration
		ok   bool
		err  error
	}
	const requests = 64
	start := make(chan struct{})
	results := make(chan result, requests)
	var statements atomic.Int64
	ctx = context.WithValue(ctx, quotaQueryCountKey{}, &statements)
	for i := range requests {
		peer := peers[i%len(peers)]
		go func() {
			<-start
			_, wait, ok, err := peer.ReserveContext(ctx, key)
			results <- result{wait, ok, err}
		}()
	}
	close(start)
	admitted := 0
	for range requests {
		got := <-results
		require.NoError(t, got.err)
		if got.ok {
			admitted++
			require.Zero(t, got.wait)
		} else {
			require.Positive(t, got.wait)
		}
	}
	require.Equal(t, peers[0].PerSecond(), admitted)
	require.EqualValues(t, requests, statements.Load(), "one bounded PostgreSQL statement per reservation")
}

func TestOAuthQuotaActiveActive(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	const primary = "198.51.100.14"
	const other = "203.0.113.27"
	for _, replicas := range []int{1, 3, 5} {
		t.Run(fmt.Sprintf("replicas=%d", replicas), func(t *testing.T) {
			dsn := setupTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			nodes := make([]quotaNode, replicas)
			clients := make([]*oauthquota.Pace, replicas)
			authorizers := make([]*oauthquota.Pace, replicas)
			for i := range nodes {
				nodes[i] = newQuotaNode(t, ctx, dsn)
				clients[i] = nodes[i].client
				authorizers[i] = nodes[i].auth
			}
			admin := nodes[0].pool
			exerciseQuotaBurst(t, ctx, admin, 1, primary, clients)
			exerciseQuotaBurst(t, ctx, admin, 2, primary, authorizers)

			var identities int
			require.NoError(t, admin.QueryRow(ctx, `SELECT count(DISTINCT key_digest)
				FROM kaname.oauth_quota_pace WHERE octet_length(key_digest)=32 AND key_digest<>sha256($1::bytea)`,
				[]byte(primary)).Scan(&identities))
			require.Equal(t, 2, identities, "axes must persist different keyed digests")

			const proofLimit = 50
			var proofStatements atomic.Int64
			proofCtx := context.WithValue(ctx, quotaQueryCountKey{}, &proofStatements)
			for i := range proofLimit {
				window := nodes[i%replicas].proofs
				wait, ok, err := window.AdmitContext(proofCtx, primary)
				require.NoError(t, err)
				require.True(t, ok)
				require.Zero(t, wait)
			}
			startProofs := make(chan struct{})
			recorded := make(chan error, proofLimit)
			for i := range proofLimit {
				window := nodes[i%replicas].proofs
				go func() {
					<-startProofs
					recorded <- window.RecordContext(proofCtx, primary)
				}()
			}
			close(startProofs)
			for range proofLimit {
				require.NoError(t, <-recorded)
			}
			require.EqualValues(t, 2*proofLimit, proofStatements.Load())

			last := replicas - 1
			nodes[last].pool.Close()
			restarted := newQuotaNode(t, ctx, dsn)
			requirePaceExhausted(t, ctx, restarted.client, primary)
			requirePaceExhausted(t, ctx, restarted.auth, primary)
			wait, ok, err := restarted.proofs.AdmitContext(ctx, primary)
			require.NoError(t, err)
			require.False(t, ok)
			require.Greater(t, wait, 14*time.Minute)
			require.LessOrEqual(t, wait, 15*time.Minute)

			spendQuota(t, ctx, restarted.client, other)
			spendQuota(t, ctx, restarted.auth, other)
			wait, ok, err = restarted.proofs.AdmitContext(ctx, other)
			require.NoError(t, err)
			require.True(t, ok)
			require.Zero(t, wait)

			// Move past the refill horizon and the oldest proof's deadline
			// on the database clock. Neither rollover depends on a pod timer.
			_, err = restarted.pool.Exec(ctx, `UPDATE kaname.oauth_quota_pace
				SET touched_at=clock_timestamp()-interval '1 second';
				UPDATE kaname.oauth_quota_failed_proofs SET failures[1]=clock_timestamp()-interval '15 minutes'`)
			require.NoError(t, err)
			spendQuota(t, ctx, restarted.client, primary)
			spendQuota(t, ctx, restarted.auth, primary)
			wait, ok, err = restarted.proofs.AdmitContext(ctx, primary)
			require.NoError(t, err)
			require.True(t, ok)
			require.Zero(t, wait)

			// A new failed proof restores the block with the deadline of the
			// next oldest failure. The count neither restarts nor becomes 51.
			require.NoError(t, restarted.proofs.RecordContext(ctx, primary))
			wait, ok, err = restarted.proofs.AdmitContext(ctx, primary)
			require.NoError(t, err)
			require.False(t, ok)
			require.Greater(t, wait, 14*time.Minute)
		})
	}
}

func TestOAuthQuotaRefundAndCleanup(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	first := newQuotaNode(t, ctx, dsn)
	second := newQuotaNode(t, ctx, dsn)
	a, err := first.store.ClientPace(1)
	require.NoError(t, err)
	b, err := second.store.ClientPace(1)
	require.NoError(t, err)
	const key = "app-refund"

	exchange, abort := context.WithCancel(ctx)
	old := spendQuota(t, exchange, a, key)
	requirePaceExhausted(t, ctx, b, key)
	abort()
	old()
	newRefund := spendQuota(t, ctx, b, key)
	old()
	requirePaceExhausted(t, ctx, a, key)

	_, err = first.pool.Exec(ctx, `UPDATE kaname.oauth_quota_pace
		SET touched_at=clock_timestamp()-interval '1 second'`)
	require.NoError(t, err)
	spendQuota(t, ctx, a, key)
	newRefund()
	requirePaceExhausted(t, ctx, b, key)

	// Proofs already admitted before exhaustion can report a later failure.
	// Retaining the latest three determines when exactly two remain.
	window, err := second.store.FailedProofs(3, 15*time.Minute)
	require.NoError(t, err)
	for range 4 {
		require.NoError(t, window.RecordContext(ctx, key))
	}
	var retained int
	require.NoError(t, first.pool.QueryRow(ctx,
		`SELECT cardinality(failures) FROM kaname.oauth_quota_failed_proofs`).Scan(&retained))
	require.Equal(t, 3, retained)

	// Seed expired rows spanning multiple batches and pin one expired key.
	// Work on later independent rows must continue past this row.
	_, err = first.pool.Exec(ctx, `
		INSERT INTO kaname.oauth_quota_pace (axis,key_digest,generation,tokens,touched_at,expires_at)
		SELECT 2,sha256(i::text::bytea),gen_random_uuid(),0,clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second'
		FROM generate_series(1, 1200) i;
		INSERT INTO kaname.oauth_quota_failed_proofs (key_digest,failures,expires_at)
		SELECT sha256(i::text::bytea),ARRAY[clock_timestamp()-interval '16 minutes'],clock_timestamp()-interval '1 minute'
		FROM generate_series(1, 1200) i`)
	require.NoError(t, err)
	tx, err := first.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT key_digest FROM kaname.oauth_quota_failed_proofs
		WHERE key_digest=sha256('1'::bytea) FOR UPDATE`)
	require.NoError(t, err)

	sweepCtx, stop := context.WithCancel(ctx)
	var cleaners sync.WaitGroup
	for _, node := range []quotaNode{first, second} {
		cleaners.Go(func() { node.store.RunCleanup(sweepCtx) })
	}
	defer func() {
		stop()
		cleaners.Wait()
	}()
	counts := func() (expired int, live int, queryErr error) {
		queryErr = first.pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM kaname.oauth_quota_failed_proofs WHERE expires_at<=statement_timestamp())
			+ (SELECT count(*) FROM kaname.oauth_quota_pace WHERE expires_at<=statement_timestamp()),
			(SELECT count(*) FROM kaname.oauth_quota_failed_proofs WHERE expires_at>statement_timestamp())`).Scan(&expired, &live)
		return
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		expired, live, err := counts()
		require.NoError(c, err)
		require.Equal(c, 1, expired)
		require.Equal(c, 1, live)
	}, 6*time.Second, 30*time.Millisecond)

	require.NoError(t, tx.Commit(ctx))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		expired, live, err := counts()
		require.NoError(c, err)
		require.Zero(c, expired)
		require.Equal(c, 1, live)
	}, 6*time.Second, 30*time.Millisecond)
}

func TestOAuthQuotaMigrationAndRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	ctx, admin, owner := authorityTestDB(t, migrationStage{source: migrations.FS, version: quotaMigration})
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)
	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, quotaMigration, down.Source.Version)
	_, err = oauthquota.Open(ctx, admin, time.Second, slog.New(slog.DiscardHandler))
	require.Error(t, err, "a pod must not open its quota store before the migration")

	// Create the role pair the existing initialization reuses. The test
	// database is private and only synthetic role names are enrolled.
	_, err = admin.Exec(ctx, `CREATE ROLE quota_aa09_runtime LOGIN NOINHERIT PASSWORD 'quota-aa09-synthetic';
		CREATE ROLE quota_aa09_executor LOGIN NOINHERIT;
		SELECT kaname.authority_protocol_grant_runtime('quota_aa09_runtime'::regrole);
		INSERT INTO kaname.authority_role_actor_login
		VALUES (true,'quota_aa09_runtime'::regrole,'quota_aa09_runtime','quota_aa09_executor'::regrole,'quota_aa09_executor')`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(ctx, `DELETE FROM kaname.authority_role_actor_login;
			DROP OWNED BY quota_aa09_runtime,quota_aa09_executor;
			DROP ROLE quota_aa09_runtime,quota_aa09_executor`)
		require.NoError(t, err)
	})

	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.EqualValues(t, quotaMigration, up.Source.Version)
	cfg := admin.Config()
	cfg.AfterConnect = nil
	cfg.ConnConfig.User = "quota_aa09_runtime"
	cfg.ConnConfig.Password = "quota-aa09-synthetic"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	store, err := oauthquota.Open(ctx, pool, time.Second, slog.New(slog.DiscardHandler))
	require.NoError(t, err, "an already enrolled runtime need not bootstrap again")
	pace, err := store.ClientPace(1)
	require.NoError(t, err)
	spendQuota(t, ctx, pace, "quota-runtime")
	window, err := store.FailedProofs(1, time.Minute)
	require.NoError(t, err)
	require.NoError(t, window.RecordContext(ctx, "quota-runtime-source"))
	_, ok, err := window.AdmitContext(ctx, "quota-runtime-source")
	require.NoError(t, err)
	require.False(t, ok)
	checkSecretPrivileges := func() {
		t.Helper()
		var allowed bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT has_table_privilege(
			current_user, 'kaname.authority_oauth_quota_key', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')`).Scan(&allowed))
		require.False(t, allowed)
	}
	checkSecretPrivileges()

	_, err = admin.Exec(ctx, "REVOKE UPDATE ON kaname.oauth_quota_pace FROM quota_aa09_runtime")
	require.NoError(t, err)
	_, err = oauthquota.Open(ctx, pool, time.Second, slog.New(slog.DiscardHandler))
	require.Error(t, err, "a partially granted runtime is not ready")

	// The regular bootstrap also grants the new state on a fresh install.
	_, err = admin.Exec(ctx, "SELECT kaname.authority_protocol_grant_runtime('quota_aa09_runtime'::regrole)")
	require.NoError(t, err)
	_, err = oauthquota.Open(ctx, pool, time.Second, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	checkSecretPrivileges()

	bundle := semanticBundleDB(t, ctx, admin)
	require.NoError(t, owner.PrepareAuthorityBundle(ctx, bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, bundle))
	_, err = admin.Exec(ctx, "SELECT kaname.authority_protocol_grant_runtime('quota_aa09_runtime'::regrole)")
	require.NoError(t, err)
	_, err = oauthquota.Open(ctx, pool, time.Second, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	checkSecretPrivileges()

	readCfg := pool.Config()
	readCfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	readPool, err := pgxpool.NewWithConfig(ctx, readCfg)
	require.NoError(t, err)
	t.Cleanup(readPool.Close)
	_, err = oauthquota.Open(ctx, readPool, time.Second, slog.New(slog.DiscardHandler))
	require.Error(t, err, "a read-only session cannot serve the issuing surfaces")
}

func TestOAuthQuotaCancellationAndRecovery(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin := newQuotaNode(t, ctx, dsn)
	const key = "client-waiting-on-row"
	spendQuota(t, ctx, admin.client, key)
	_, err := admin.pool.Exec(ctx, `UPDATE kaname.oauth_quota_pace SET tokens=0,
		touched_at=clock_timestamp()+interval '1 minute',
		expires_at=clock_timestamp()+interval '61 seconds'`)
	require.NoError(t, err)
	lock, err := admin.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = lock.Rollback(ctx) }()
	_, err = lock.Exec(ctx, "SELECT key_digest FROM kaname.oauth_quota_pace FOR UPDATE")
	require.NoError(t, err)

	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.MaxConns = 2
	cfg.ConnConfig.RuntimeParams["application_name"] = "aa09-cancellable-requests"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	store, err := oauthquota.Open(ctx, pool, 8*time.Second, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	pace, err := store.ClientPace(5)
	require.NoError(t, err)
	request := func(ctx context.Context) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, _, allowed, err := pace.ReserveContext(ctx, key)
			if allowed {
				err = fmt.Errorf("blocked quota request was admitted")
			}
			done <- err
		}()
		return done
	}
	waitForBackend := func() int32 {
		t.Helper()
		var pid int32
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			err := admin.pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
				WHERE datname=current_database() AND application_name=$1 AND wait_event_type='Lock'`,
				cfg.ConnConfig.RuntimeParams["application_name"]).Scan(&pid)
			require.NoError(c, err)
		}, 4*time.Second, 20*time.Millisecond)
		return pid
	}

	blocked, cancelBlocked := context.WithCancel(ctx)
	defer cancelBlocked()
	first := request(blocked)
	waitForBackend()
	waiters := make([]<-chan error, 8)
	for i := range waiters {
		waiters[i] = request(blocked)
	}
	independent, stop := context.WithTimeout(ctx, 2*time.Second)
	spendQuota(t, independent, pace, "client-with-independent-row")
	stop()
	require.EqualValues(t, 1, pool.Stat().AcquiredConns(), "only one same-key writer should use a connection")

	cancelBlocked()
	require.ErrorIs(t, <-first, context.Canceled)
	for _, waiter := range waiters {
		require.ErrorIs(t, <-waiter, context.Canceled)
	}
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, 3*time.Second, 20*time.Millisecond)

	disconnected := request(ctx)
	pid := waitForBackend()
	var terminated bool
	require.NoError(t, admin.pool.QueryRow(ctx, "SELECT pg_terminate_backend($1)", pid).Scan(&terminated))
	require.True(t, terminated)
	require.Error(t, <-disconnected)
	require.NoError(t, lock.Commit(ctx))

	// The same pool reconnects to PostgreSQL. Losing a connection did not
	// clear this client's spent quota or record effects for independent keys.
	requirePaceExhausted(t, ctx, pace, key)
	spendQuota(t, ctx, pace, "client-after-reconnect")
}
