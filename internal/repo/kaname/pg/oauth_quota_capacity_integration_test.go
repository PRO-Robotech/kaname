// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/client_token"
	ceremonyapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/oauth_ceremony"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/handler/ceremonyhttp"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/oauthquota"
)

func TestOAuthQuotaCapacityBoundsSharedPoolWait(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const overflow = 64
	tracer := &quotaCapacityTracer{started: make(chan string, overflow+3)}
	pool, store := openQuotaCapacityStore(t, ctx, dsn, tracer)
	proofs, err := store.FailedProofs(1, 15*time.Minute)
	require.NoError(t, err)
	pace, err := store.AuthorizePace(10)
	require.NoError(t, err)

	logger := slog.New(slog.DiscardHandler)
	source := func(r *http.Request) string { return r.RemoteAddr }
	census := ceremonyhttp.NewCensus()
	authorize, err := ceremonyhttp.NewAuthorize(ceremonyhttp.AuthorizeConfig{
		UseCase: &ceremonyapp.AuthorizeUseCase{}, Census: census, Logger: logger,
		Pace: pace, InFlightCeiling: 1, Source: source,
	})
	require.NoError(t, err)
	token, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
		BodyCeiling: 1024, InFlightCeiling: 1, Logger: logger, FailedProofs: proofs, Source: source,
	}, &clientassertion.Verifier{}, &client_token.UseCase{})
	require.NoError(t, err)

	// Occupy the runtime pool with unrelated work. An acquire trace is emitted
	// before pgxpool waits, even when no SQL can start.
	var held []*pgxpool.Conn
	release := sync.OnceFunc(func() {
		for _, conn := range held {
			conn.Release()
		}
	})
	defer release()
	for range pool.Config().MaxConns {
		conn, err := pool.Acquire(ctx)
		require.NoError(t, err)
		held = append(held, conn)
	}

	type endpoint struct {
		handler http.Handler
		method  string
		path    string
		form    string
	}
	auth := endpoint{handler: authorize, method: http.MethodGet, path: ceremonyhttp.AuthorizePath}
	exchange := endpoint{
		handler: token, method: http.MethodPost, path: clienttokenhttp.TokenPath,
		form: "grant_type=client_credentials",
	}
	send := func(parent context.Context, target endpoint, source string) <-chan *httptest.ResponseRecorder {
		response := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			request := httptest.NewRequest(target.method, target.path, strings.NewReader(target.form))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.RemoteAddr = source
			request = request.WithContext(context.WithValue(parent, quotaCapacitySource{}, source))
			rec := httptest.NewRecorder()
			target.handler.ServeHTTP(rec, request)
			response <- rec
		}()
		return response
	}

	old, abortOld := context.WithCancel(ctx)
	defer abortOld()
	first := send(old, auth, "198.51.100.1")
	require.Equal(t, "198.51.100.1", quotaCapacityReceive(t, ctx, tracer.started))
	second := send(ctx, exchange, "198.51.100.2")
	require.Equal(t, "198.51.100.2", quotaCapacityReceive(t, ctx, tracer.started))

	// Both surfaces share the two available precheck slots. Distinct keys in
	// the burst must never enter the PostgreSQL queue or run downstream.
	endpoints := []endpoint{auth, exchange}
	var responses [overflow]<-chan *httptest.ResponseRecorder
	for i := range responses {
		responses[i] = send(ctx, endpoints[i%len(endpoints)], fmt.Sprintf("192.0.2.%d", i+1))
	}
	quick, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	for _, response := range responses {
		got := quotaCapacityReceive(t, quick, response)
		require.Equal(t, http.StatusServiceUnavailable, got.Code)
		require.Equal(t, "1", got.Header().Get("Retry-After"))
		require.Empty(t, got.Header().Get("Location"))
	}
	require.Empty(t, tracer.started)
	require.EqualValues(t, overflow/2, census.Read()[string(ceremonyhttp.OutcomeAuthorizeUnavailable)])
	require.EqualValues(t, overflow/2, token.Outcomes()[clientassertion.OutcomeQuotaUnavailable])
	require.Zero(t, census.Read()[string(ceremonyhttp.OutcomeAuthorizeInFlightCeilingReached)])
	require.Zero(t, token.Outcomes()[clientassertion.OutcomeInFlightCeilingReached])

	abortOld()
	require.Equal(t, http.StatusServiceUnavailable, quotaCapacityReceive(t, ctx, first).Code)
	require.EqualValues(t, 1, pool.Stat().CanceledAcquireCount())
	replacement := send(ctx, auth, "198.51.100.3")
	require.Equal(t, "198.51.100.3", quotaCapacityReceive(t, ctx, tracer.started))
	release()
	// Both remaining requests complete the quota check and reach form
	// validation. They intentionally omit the credentials handled after it.
	require.Equal(t, http.StatusBadRequest, quotaCapacityReceive(t, ctx, replacement).Code)
	require.Equal(t, http.StatusBadRequest, quotaCapacityReceive(t, ctx, second).Code)
	require.Zero(t, pool.Stat().AcquiredConns())
	var charged int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.oauth_quota_pace WHERE axis=2").Scan(&charged))
	require.Equal(t, 1, charged, "only the admitted authorization request spent quota")

	require.NoError(t, proofs.RecordContext(ctx, "198.51.100.4"))
	got := quotaCapacityReceive(t, ctx, send(ctx, exchange, "198.51.100.4"))
	require.Equal(t, http.StatusTooManyRequests, got.Code)
	require.NotEqual(t, "1", got.Header().Get("Retry-After"))
}

func TestOAuthQuotaCapacityPreservesIndependentKeysAndSettlements(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := newQuotaNode(t, ctx, dsn)
	pool, store := openQuotaCapacityStore(t, ctx, dsn, nil)
	pace, err := store.AuthorizePace(10)
	require.NoError(t, err)
	client, err := store.ClientPace(1)
	require.NoError(t, err)
	proofs, err := store.FailedProofs(1, 15*time.Minute)
	require.NoError(t, err)

	const hotA, hotB = "198.51.100.11", "198.51.100.12"
	spendQuota(t, ctx, admin.auth, hotA)
	spendQuota(t, ctx, admin.auth, hotB)
	finished, abortFinished := context.WithCancel(ctx)
	defer abortFinished()
	refund := spendQuota(t, finished, client, "client-pending-refund")
	_, err = admin.pool.Exec(ctx, `UPDATE kaname.oauth_quota_pace SET
		touched_at=clock_timestamp()+interval '1 minute',
		expires_at=clock_timestamp()+interval '61 seconds' WHERE axis=1`)
	require.NoError(t, err)
	requirePaceExhausted(t, ctx, client, "client-pending-refund")
	abortFinished()

	lock, err := admin.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = lock.Rollback(ctx) }()
	_, err = lock.Exec(ctx, "SELECT key_digest FROM kaname.oauth_quota_pace WHERE axis=2 FOR UPDATE")
	require.NoError(t, err)

	waitForLocked := func(backendCount int) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var blocked int
			err := admin.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname=current_database() AND application_name=$1 AND wait_event_type='Lock'`,
				quotaCapacityApplicationName).Scan(&blocked)
			require.NoError(c, err)
			assert.Equal(c, backendCount, blocked)
		}, 3*time.Second, 10*time.Millisecond)
	}
	reserve := func(parent context.Context, source string) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, _, ok, err := pace.ReserveContext(parent, source)
			if ok {
				err = fmt.Errorf("authorization unexpectedly passed the row lock")
			}
			done <- err
		}()
		return done
	}

	sameKey, stopSameKey := context.WithCancel(ctx)
	defer stopSameKey()
	sameKeyRequests := []<-chan error{reserve(sameKey, hotA)}
	waitForLocked(1)
	for range 16 {
		sameKeyRequests = append(sameKeyRequests, reserve(sameKey, hotA))
	}
	spendQuota(t, ctx, pace, "203.0.113.11")
	require.EqualValues(t, 1, pool.Stat().AcquiredConns(), "other requests on one key must wait outside the pool")

	distinctKey, stopDistinctKey := context.WithCancel(ctx)
	defer stopDistinctKey()
	last := reserve(distinctKey, hotB)
	waitForLocked(2)
	_, allowed, err := proofs.AdmitContext(ctx, "203.0.113.12")
	require.ErrorIs(t, err, oauthquota.ErrAdmissionCapacity)
	require.False(t, allowed)

	// A saturated precheck queue leaves space for requests that have already
	// reached verification. Settling their outcomes outlives caller cancellation.
	require.NoError(t, proofs.RecordContext(finished, "203.0.113.12"))
	refund()
	spendQuota(t, ctx, client, "client-pending-refund")
	require.EqualValues(t, 2, pool.Stat().AcquiredConns())

	stopSameKey()
	for _, req := range sameKeyRequests {
		require.ErrorIs(t, quotaCapacityReceive(t, ctx, req), context.Canceled)
	}
	spendQuota(t, ctx, pace, "203.0.113.13")
	wait, allowed, err := proofs.AdmitContext(ctx, "203.0.113.12")
	require.NoError(t, err)
	require.False(t, allowed)
	require.Greater(t, wait, 14*time.Minute)

	waitForLocked(1)
	var terminated bool
	require.NoError(t, admin.pool.QueryRow(ctx, `SELECT pg_terminate_backend(pid)
		FROM pg_stat_activity WHERE datname=current_database()
		AND application_name=$1 AND wait_event_type='Lock'`, quotaCapacityApplicationName).Scan(&terminated))
	require.True(t, terminated)
	require.Error(t, quotaCapacityReceive(t, ctx, last))
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, lock.Rollback(ctx))
	spendQuota(t, ctx, pace, hotB)
}

const quotaCapacityApplicationName = "aa09-admission-capacity"

type quotaCapacitySource struct{}

type quotaCapacityTracer struct {
	quotaQueryTracer
	started chan string
}

func (q *quotaCapacityTracer) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	if source, ok := ctx.Value(quotaCapacitySource{}).(string); ok {
		q.started <- source
	}
	return ctx
}

func (*quotaCapacityTracer) TraceAcquireEnd(context.Context, *pgxpool.Pool, pgxpool.TraceAcquireEndData) {
}

func openQuotaCapacityStore(t *testing.T, ctx context.Context, dsn string, tracer *quotaCapacityTracer) (*pgxpool.Pool, *oauthquota.Store) {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.MaxConns = 4
	cfg.ConnConfig.RuntimeParams["application_name"] = quotaCapacityApplicationName
	if tracer != nil {
		cfg.ConnConfig.Tracer = tracer
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	store, err := oauthquota.Open(ctx, pool, 10*time.Second, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	return pool, store
}

func quotaCapacityReceive[T any](t *testing.T, ctx context.Context, result <-chan T) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-ctx.Done():
		t.Fatalf("timed out waiting for quota capacity result: %v", ctx.Err())
		var zero T
		return zero
	}
}
