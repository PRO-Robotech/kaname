// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func recoveryReplica(t *testing.T, pool *pgxpool.Pool, limit int) *humansession.RequestRecoveryUseCase {
	t.Helper()
	store := pg.NewHumanSessionRepo(pool)
	uc, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
		Store: store, Queue: store, CodeTTL: rcTTL, Sources: store, SourcePace: recoveryTimingSourcePace,
		MailLimit: outboxtypes.InviteMailRateLimit{MaxPerWindow: limit, Window: time.Hour},
	})
	require.NoError(t, err)
	return uc
}

func checkRecoveryEffects(t *testing.T, pool *pgxpool.Pool, user domain.UserID, codes, letters int) {
	t.Helper()
	var gotCodes, gotLetters int
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT
		(SELECT count(*) FROM recovery_codes WHERE user_id=$1 AND consumed_at IS NULL),
		(SELECT count(*) FROM invite_mail_outbox WHERE resource_id=$1)`, string(user)).Scan(&gotCodes, &gotLetters))
	require.Equal(t, codes, gotCodes)
	require.Equal(t, letters, gotLetters)
}

func TestRecoveryDispatchSurvivesReplicaLoss(t *testing.T) {
	pool := hsPool(t)
	ctx := t.Context()
	people := lmPeople(t, pool, "rdq", 5)
	send := func(addr string) {
		t.Helper()
		// Throw the front-end instance away immediately. Its local wakeup
		// cannot help a peer and its observer cannot submit another request.
		require.NoError(t, recoveryReplica(t, pool, 1).Execute(ctx, humansession.RequestRecoveryInput{Email: addr, Source: "192.0.2.3"}))
	}
	send("rdq-00@example.invalid")
	send("rdq-01@example.invalid")
	send("rdq-02@example.invalid")
	send("rdq-03@example.invalid")
	send("later@example.invalid")
	var queued, blind, leaked int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE user_id IS NULL),
		count(*) FILTER(WHERE row_to_json(q)::text LIKE '%@example.invalid%') FROM recovery_dispatch q`).Scan(&queued, &blind, &leaked))
	require.Equal(t, 5, queued)
	require.Equal(t, 1, blind)
	require.Zero(t, leaked)
	for _, id := range people {
		checkRecoveryEffects(t, pool, id, 0, 0)
	}
	// No reassignment of a pending intent when the old address is moved
	// or a previously unknown address is registered.
	_, err := pool.Exec(ctx, `UPDATE users SET email=CASE WHEN id=$1 THEN 'moved@example.invalid' ELSE 'later@example.invalid' END
		WHERE id IN ($1,$2)`, string(people[1]), string(people[4]))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE recovery_dispatch SET requested_at=now()-interval '2 hours', expires_at=now()-interval '1 hour' WHERE user_id=$1`, string(people[2]))
	require.NoError(t, err)

	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(ctx) }()
	_, err = holder.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, string(people[0]))
	require.NoError(t, err)
	peer := recoveryReplica(t, pool, 1)
	processed, err := peer.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.True(t, processed)
	var failures int
	require.NoError(t, pool.QueryRow(ctx, `SELECT failures FROM recovery_dispatch WHERE user_id=$1`, string(people[0])).Scan(&failures))
	require.Equal(t, 1, failures)
	for range 4 {
		more, err := peer.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more)
	}
	for _, i := range []int{0, 1, 2, 4} {
		checkRecoveryEffects(t, pool, people[i], 0, 0)
	}
	checkRecoveryEffects(t, pool, people[3], 1, 1)
	require.NoError(t, holder.Rollback(ctx))
	_, err = pool.Exec(ctx, `UPDATE recovery_dispatch SET available_at=now()`)
	require.NoError(t, err)
	// All consumers start together. The lost response to the successful
	// transaction is represented by polling the same database once more.
	start := make(chan struct{})
	var wg sync.WaitGroup
	type result struct {
		consumed bool
		err      error
	}
	results := make(chan result, 3)
	for range 3 {
		replica := recoveryReplica(t, pool, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := replica.ProcessRecovery(ctx)
			results <- result{ok, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	n := 0
	for v := range results {
		require.NoError(t, v.err)
		if v.consumed {
			n++
		}
	}
	require.Equal(t, 1, n)
	more, err := peer.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.False(t, more)
	checkRecoveryEffects(t, pool, people[0], 1, 1)
	var previous string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM recovery_codes WHERE user_id=$1`, string(people[0])).Scan(&previous))
	send("rdq-00@example.invalid")
	more, err = peer.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.True(t, more)
	checkRecoveryEffects(t, pool, people[0], 1, 1)
	var current string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM recovery_codes WHERE user_id=$1`, string(people[0])).Scan(&current))
	require.Equal(t, previous, current, "recipient pacing rolled back supersession")
}

func TestRecoveryDispatchExpiryAtDeferredRelease(t *testing.T) {
	pool := hsPool(t)
	ctx := t.Context()
	person := lmPeople(t, pool, "rde", 1)[0]
	replica := recoveryReplica(t, pool, 2)
	request := humansession.RequestRecoveryInput{Email: "rde-00@example.invalid"}
	send := func() {
		t.Helper()
		require.NoError(t, replica.Execute(ctx, request))
	}
	consume := func() {
		t.Helper()
		more, err := replica.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more)
	}
	codeID := func() string {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM recovery_codes WHERE user_id=$1",
			string(person)).Scan(&id))
		return id
	}
	send()
	consume()
	original := codeID()
	send()
	// Pause the transaction at the deferred work on the DELETE, after the
	// replacement, mail and quota charge have all been staged. The sequence
	// witnesses that boundary even when the whole savepoint is rolled back.
	_, err := pool.Exec(ctx, `CREATE SEQUENCE kaname.test_recovery_deferred_calls;
		CREATE FUNCTION kaname.test_expire_after_removal() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		    IF EXISTS(SELECT FROM kaname.recovery_codes WHERE user_id=OLD.user_id AND expires_at=OLD.expires_at) THEN
		        PERFORM nextval('kaname.test_recovery_deferred_calls');
		        PERFORM pg_sleep(greatest(0,extract(epoch FROM OLD.expires_at-clock_timestamp()))+0.02);
		    END IF;
		    RETURN NULL;
		END $$;
		CREATE CONSTRAINT TRIGGER test_expire_after_removal
		    AFTER DELETE ON kaname.recovery_dispatch DEFERRABLE INITIALLY DEFERRED
		    FOR EACH ROW WHEN (OLD.expires_at-OLD.requested_at < interval '5 seconds')
		    EXECUTE FUNCTION kaname.test_expire_after_removal();
		UPDATE kaname.recovery_dispatch SET expires_at=clock_timestamp()+interval '1 second'`)
	require.NoError(t, err)
	consume()
	var expired bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT is_called AND last_value=1
	    AND NOT EXISTS(SELECT FROM kaname.recovery_dispatch) FROM kaname.test_recovery_deferred_calls`).Scan(&expired))
	require.True(t, expired)
	require.Equal(t, original, codeID())
	checkRecoveryEffects(t, pool, person, 1, 1)
	send()
	consume()
	require.NotEqual(t, original, codeID(), "expired issuance consumed the last recipient slot")
	checkRecoveryEffects(t, pool, person, 1, 2)
}

func TestRecoveryDispatchBoundsPoolWait(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
	defer stop()
	const hot = "busy@example.invalid"
	const peers = 32
	tracer := &quotaCapacityTracer{started: make(chan string, peers+4)}
	pool, _ := openQuotaCapacityStore(t, ctx, dsn, tracer)
	store := pg.NewHumanSessionRepo(pool)
	publish := func(ctx context.Context, address string) error {
		return store.PublishRecovery(context.WithValue(ctx, quotaCapacitySource{}, address),
			address, humansession.RecoveryTarget{}, rcTTL)
	}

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
	first, other := make(chan error, 1), make(chan error, 1)
	go func() { first <- publish(ctx, hot) }()
	require.Equal(t, hot, quotaCapacityReceive(t, ctx, tracer.started))
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	started := make(chan struct{}, peers)
	ended := make(chan error, peers)
	for range peers {
		go func() {
			started <- struct{}{}
			ended <- publish(wait, hot)
		}()
	}
	for range peers {
		quotaCapacityReceive(t, ctx, started)
	}
	const cold = "independent@example.invalid"
	go func() { other <- publish(ctx, cold) }()
	require.Equal(t, cold, quotaCapacityReceive(t, ctx, tracer.started))
	require.ErrorContains(t, publish(ctx, "overflow@example.invalid"), "capacity")
	cancel()
	for range peers {
		require.ErrorIs(t, quotaCapacityReceive(t, ctx, ended), context.Canceled)
	}
	require.Empty(t, tracer.started, "same-key contenders entered the pool")
	release()
	require.NoError(t, quotaCapacityReceive(t, ctx, first))
	require.NoError(t, quotaCapacityReceive(t, ctx, other))

	// A lock held by a different process must cost at most one checkout
	// for this address, with a database deadline even for a long request.
	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.Background()) }()
	_, err = holder.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('kaname.recovery_dispatch:' || $1::text,0))", hot)
	require.NoError(t, err)
	requireAccessDefinitionSQLState(t, publish(ctx, hot), "55P03")
	require.NoError(t, publish(ctx, cold))
	require.NoError(t, holder.Rollback(ctx))
	require.NoError(t, publish(ctx, hot))
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.recovery_dispatch").Scan(&count))
	require.Equal(t, 4, count, "only successfully admitted requests must be durable")
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, time.Second, time.Millisecond)
}

func TestRecoveryDispatchCancellationAndIsolation(t *testing.T) {
	pool := hsPool(t)
	ctx := t.Context()
	people := lmPeople(t, pool, "rdc", 3)
	store := pg.NewHumanSessionRepo(pool)
	origin := recoveryReplica(t, pool, 10)
	for _, i := range []int{0, 0, 1, 2} {
		require.NoError(t, origin.Execute(ctx, humansession.RequestRecoveryInput{Email: fmt.Sprintf("rdc-%02d@example.invalid", i)}))
	}
	started := make(chan struct{})
	lost, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	code, _ := rcCode(t, "rcv-interrupted", people[0], time.Now().UTC())
	go func() {
		_, _, err := store.ConsumeRecovery(lost, func(ctx context.Context, w humansession.RecoveryIssuer, u humansession.RecoveryTarget, at, until, now time.Time) error {
			if u.User.ID != code.UserID {
				return errors.New("claim selected the wrong recipient")
			}
			if e := w.InsertRecoveryCode(ctx, code); e != nil {
				return e
			}
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("interrupted claim ended before the barrier: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("first claim never reached its write")
	}
	peer := recoveryReplica(t, pool, 10)
	for _, id := range people[1:] {
		more, err := peer.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more)
		checkRecoveryEffects(t, pool, id, 1, 1)
	}
	more, err := peer.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.False(t, more, "another request for the busy recipient cannot jump the queue")
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled consumer retained the transaction")
	}
	checkRecoveryEffects(t, pool, people[0], 0, 0)

	// Stopping after an issuance error preserves that error and rolls the
	// staged write back without marking the shared request as failed.
	interrupted, stop := context.WithCancel(ctx)
	defer stop()
	processed, outcome, err := store.ConsumeRecovery(interrupted, func(ctx context.Context, w humansession.RecoveryIssuer, u humansession.RecoveryTarget, at, until, now time.Time) error {
		if err := w.InsertRecoveryCode(ctx, code); err != nil {
			return err
		}
		err := w.InsertRecoveryCode(ctx, code)
		stop()
		return err
	})
	require.ErrorIs(t, err, iamerr.ErrAlreadyExists)
	require.False(t, processed)
	require.Empty(t, outcome)
	checkRecoveryEffects(t, pool, people[0], 0, 0)
	var failures int
	require.NoError(t, pool.QueryRow(ctx, `SELECT failures FROM recovery_dispatch WHERE user_id=$1 ORDER BY id LIMIT 1`, people[0]).Scan(&failures))
	require.Zero(t, failures)

	// A failure after staging a replacement must not discard the request.
	processed, outcome, err = store.ConsumeRecovery(ctx, func(ctx context.Context, w humansession.RecoveryIssuer, u humansession.RecoveryTarget, at, until, now time.Time) error {
		return errors.New("simulated storage outage")
	})
	require.NoError(t, err)
	require.True(t, processed)
	require.Equal(t, humansession.RecoveryRequestStoreFailed, outcome)
	_, err = pool.Exec(ctx, `UPDATE recovery_dispatch SET available_at=now()`)
	require.NoError(t, err)
	for range 2 {
		more, err = peer.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more)
	}
	checkRecoveryEffects(t, pool, people[0], 1, 2)
	more, err = peer.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.False(t, more)
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, time.Second, 10*time.Millisecond)
}

// Lose only the acknowledgement, after the real database commit.
type lostRecoveryReply struct{ humansession.RecoveryQueue }

func (q lostRecoveryReply) PublishRecovery(ctx context.Context, address string, u humansession.RecoveryTarget, ttl time.Duration) error {
	if err := q.RecoveryQueue.PublishRecovery(ctx, address, u, ttl); err != nil {
		return err
	}
	return errors.New("admission reply lost")
}

func TestRecoveryDispatchCommitBoundaryAndSourceWindow(t *testing.T) {
	pool := hsPool(t)
	ctx := t.Context()
	people := lmPeople(t, pool, "rdb", 2)
	repo := pg.NewHumanSessionRepo(pool)
	source := humansession.SourcePace{Limit: 1, Window: time.Hour}
	obs := newRecoveryTimingObserver()
	newReplica := func(queue humansession.RecoveryQueue) *humansession.RequestRecoveryUseCase {
		t.Helper()
		uc, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
			Store: repo, Queue: queue, CodeTTL: rcTTL, Observer: obs, Sources: repo,
			SourcePace: source, MailLimit: recoveryTimingMailLimit,
		})
		require.NoError(t, err)
		return uc
	}
	front, other := newReplica(repo), newReplica(repo)
	// Only a deferred trigger can distinguish COMMIT from the completed INSERT.
	_, err := pool.Exec(ctx, `CREATE FUNCTION kaname.test_dispatch_before_commit() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(71282,28001); RETURN NULL; END $$;
		CREATE CONSTRAINT TRIGGER test_dispatch_before_commit
		AFTER INSERT ON kaname.recovery_dispatch DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW EXECUTE FUNCTION kaname.test_dispatch_before_commit()`)
	require.NoError(t, err)
	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(context.Background()) }()
	_, err = holder.Exec(ctx, "SELECT pg_advisory_xact_lock(71282,28001)")
	require.NoError(t, err)
	request := humansession.RequestRecoveryInput{Email: "rdb-00@example.invalid", Source: "192.0.2.41"}
	done := make(chan error, 1)
	go func() { done <- front.Execute(ctx, request) }()
	require.Eventually(t, func() bool {
		var blocked bool
		return pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND database=
			(SELECT oid FROM pg_database WHERE datname=current_database()) AND classid=71282 AND objid=28001 AND NOT granted)`).Scan(&blocked) == nil && blocked
	}, 3*time.Second, 10*time.Millisecond)
	select {
	case result := <-done:
		t.Fatalf("public call returned before admission committed: %v", result)
	default:
	}
	more, err := other.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.False(t, more)
	require.NoError(t, holder.Commit(ctx))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(4 * time.Second):
		t.Fatal("admission did not return after commit")
	}
	require.NoError(t, other.Execute(ctx, request))
	require.Equal(t, 1, obs.count(humansession.RecoveryRequestSourcePaced))
	request.Email = "rdb-01@example.invalid"
	request.Source = "192.0.2.42"
	require.ErrorIs(t, newReplica(lostRecoveryReply{repo}).Execute(ctx, request), humansession.ErrStoreUnavailable)
	for i, id := range people {
		more, err = other.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more, "missing committed request %d", i)
		checkRecoveryEffects(t, pool, id, 1, 1)
	}
	more, err = other.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.False(t, more, "paced source or lost reply produced an extra request")
	require.Equal(t, 2, obs.count(humansession.RecoveryRequestQueued))
}

// A calibrated, real code+mail write on one lane must be visible to the
// same measurement that judges the three normal responses (Ф5-20…22).
func TestRecoveryDispatchRequestTiming(t *testing.T) {
	pool := hsPool(t)
	people := lmPeople(t, pool, "rdt", 3)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := pool.Exec(ctx, "UPDATE users SET email_verified_at=now() WHERE id=ANY($1)", []string{string(people[0]), string(people[2])})
	require.NoError(t, err)
	repo := pg.NewHumanSessionRepo(pool)
	capture := &captureDispatcher{}
	calibration := newRecoveryTimingObserver()
	require.NoError(t, newRequestUC(t, repo, capture, calibration).Execute(ctx,
		humansession.RequestRecoveryInput{Email: "rdt-02@example.invalid", Source: recoveryTimingSource}))
	require.NotNil(t, capture.work)
	var samples []time.Duration
	for range recoveryTimingCostSamples {
		start := time.Now()
		capture.work(ctx)
		samples = append(samples, time.Since(start))
	}
	ceiling := medianOf(samples)
	require.Positive(t, ceiling)
	require.GreaterOrEqual(t, recoveryTimingLaneN, recoveryTimingFloor)
	t.Logf("independent code and outbox median %v, samples %d", ceiling, len(samples))
	for _, defect := range []string{"normal", "verified", "eligible", "unknown"} {
		t.Run(defect, func(t *testing.T) {
			obs := newRecoveryTimingObserver()
			uc, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
				Store: repo, Queue: repo, CodeTTL: rcTTL, Observer: obs, Sources: repo,
				SourcePace: recoveryTimingSourcePace, MailLimit: recoveryTimingMailLimit,
			})
			require.NoError(t, err)
			bg, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { defer close(done); uc.RunRecovery(bg) }()
			defer func() { stop(); <-done }()
			v := &recoveryLane{tag: "verified", name: "verified", email: "rdt-00@example.invalid"}
			a := &recoveryLane{tag: "eligible", name: "eligible", email: "rdt-01@example.invalid"}
			z := &recoveryLane{tag: "unknown", name: "unknown", email: "rdt-03@example.invalid"}
			lanes := []*recoveryLane{v, a, z}
			for _, l := range lanes {
				if l.tag == defect {
					l.after = capture.work
				}
			}
			verdicts, rows, spread := runRecoveryLanes(t, uc, lanes, []recoveryPair{{"Ф5-20", v, z}, {"Ф5-29", a, z}})
			for _, row := range rows {
				t.Log(row)
			}
			require.Eventually(t, func() bool {
				var n int
				return pool.QueryRow(ctx, "SELECT count(*) FROM kaname.recovery_dispatch").Scan(&n) == nil && n == 0
			}, 15*time.Second, 20*time.Millisecond)
			stop()
			<-done
			obs.mustBeExecuted(t, defect)
			obs.mustHaveQueued(t, defect, 2*(recoveryTimingLaneN+1), recoveryTimingLaneN+1)
			require.Zero(t, obs.count(humansession.RecoveryRequestExpired))
			require.LessOrEqual(t, spread, ceiling, "measurement noise exceeds the calibrated difference")
			for _, v := range verdicts {
				switch defect {
				case "normal":
					require.False(t, v.red, v.text)
				case v.pair.coded.tag, v.pair.nobody.tag:
					require.True(t, v.red, "failed to see the additional synchronous work on %s", defect)
					require.Equal(t, defect, v.slower.tag)
				}
			}
		})
	}
	calibration.mustBeExecuted(t, "injected work")
	calibration.mustHaveQueued(t, "injected work", recoveryTimingCostSamples+3*(recoveryTimingLaneN+1), 0)
}

// TestRecoveryDispatchEligibilityAfterWait exercises the mailbox-owner
// contract (kaname#458). A later change can disqualify an accepted request,
// but it must never promote a request initially received without a target.
func TestRecoveryDispatchEligibilityAfterWait(t *testing.T) {
	pool := hsPool(t)
	ctx := t.Context()
	people := lmPeople(t, pool, "rde", 12)
	origin, worker := recoveryReplica(t, pool, 20), recoveryReplica(t, pool, 20)
	login := pg.NewLoginMethodRepo(pool)
	password := func(i int) {
		t.Helper()
		_, err := login.Create(ctx, domain.LoginMethod{UserID: people[i], Kind: domain.LoginMethodPassword,
			Verifier: lmVerifier(t, "$2a$12$test.recovery.fixture"), State: domain.LoginMethodStateActive})
		require.NoError(t, err)
	}
	status := func(i int, state string) {
		t.Helper()
		_, err := pool.Exec(ctx, `UPDATE users SET invite_status=$2,external_id=CASE WHEN $2='PENDING' THEN '' ELSE external_id END,
			invited_by=CASE WHEN $2='PENDING' THEN $3::text ELSE NULL END,
			invite_expires_at=CASE WHEN $2='PENDING' THEN now()+interval '1 day' ELSE NULL END WHERE id=$1`,
			string(people[i]), state, string(people[0]))
		require.NoError(t, err)
	}
	send := func(i int) {
		t.Helper()
		require.NoError(t, origin.Execute(ctx, humansession.RequestRecoveryInput{Email: fmt.Sprintf("rde-%02d@example.invalid", i)}))
	}
	consume := func(i, want int) {
		t.Helper()
		more, err := worker.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more)
		checkRecoveryEffects(t, pool, people[i], want, want)
	}
	for i, c := range []struct {
		state       string
		hasPassword bool
		want        int
	}{
		{"ACTIVE", false, 1}, {"ACTIVE", true, 1}, {"PENDING", false, 0},
		{"PENDING", true, 1}, {"BLOCKED", false, 0}, {"BLOCKED", true, 0},
	} {
		t.Run(fmt.Sprintf("%s/password=%t", c.state, c.hasPassword), func(t *testing.T) {
			if c.state != "ACTIVE" {
				status(i, c.state)
			}
			if c.hasPassword {
				password(i)
			}
			send(i)
			consume(i, c.want)
		})
	}
	// Admission never transferred to a newly eligible PENDING record.
	status(6, "PENDING")
	send(6)
	password(6)
	consume(6, 0)
	// Conversely, withdrawal of a PENDING record's way in closes admission.
	status(7, "PENDING")
	password(7)
	send(7)
	_, err := pool.Exec(ctx, "DELETE FROM user_login_methods WHERE user_id=$1 AND kind='password'", string(people[7]))
	require.NoError(t, err)
	consume(7, 0)

	for _, test := range []struct {
		name            string
		index, expected int
		change          string
	}{
		{"blocked", 8, 0, "UPDATE users SET invite_status='BLOCKED' WHERE id=$1"},
		{"changed-owner", 9, 0, "UPDATE users SET email='moved-recovery@example.invalid' WHERE id=$1"},
		{"verified", 10, 1, "UPDATE users SET email_verified_at=now() WHERE id=$1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			send(test.index)
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, test.change, string(people[test.index]))
			require.NoError(t, err)
			// Lock timeout preserves the request. Retry must repeat eligibility.
			consume(test.index, 0)
			var failures int
			require.NoError(t, pool.QueryRow(ctx, "SELECT failures FROM recovery_dispatch WHERE user_id=$1", string(people[test.index])).Scan(&failures))
			require.Equal(t, 1, failures)
			require.NoError(t, tx.Commit(ctx))
			_, err = pool.Exec(ctx, "UPDATE recovery_dispatch SET available_at=now() WHERE user_id=$1", string(people[test.index]))
			require.NoError(t, err)
			consume(test.index, test.expected)
		})
	}
	send(11)
	password(11)
	consume(11, 1)
	more, err := worker.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.False(t, more)
}

func TestRecoveryDispatchAddressGeneration(t *testing.T) {
	pool := hsPool(t)
	ctx := t.Context()
	person := lmPeople(t, pool, "rdg", 1)[0]
	store := pg.NewHumanSessionRepo(pool)
	peer := recoveryReplica(t, pool, 5)
	const original = "rdg-00@example.invalid"
	read := func() humansession.RecoveryTarget {
		t.Helper()
		target, found, err := store.RecoveryTarget(ctx, original)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, person, target.User.ID)
		return target
	}
	move := func(email domain.Email, commit bool) {
		t.Helper()
		w, err := pg.NewRegistrationStore(pool).EmailChangeWriter(ctx, person)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(context.Background()) }()
		_, err = w.ChangeEmail(ctx, person, email)
		require.NoError(t, err)
		if commit {
			require.NoError(t, w.Commit(ctx))
		}
	}
	old := read()
	require.NoError(t, store.PublishRecovery(ctx, original, old, rcTTL))
	move("intermediate@example.invalid", true)
	move(original, true)
	current := read()
	require.NotEmpty(t, current.AddressGeneration)
	require.NotEqual(t, old.AddressGeneration, current.AddressGeneration)
	// An in-flight reader can publish only after the address has returned.
	require.NoError(t, store.PublishRecovery(ctx, original, old, rcTTL))
	for range 2 {
		more, err := peer.ProcessRecovery(ctx)
		require.NoError(t, err)
		require.True(t, more)
		checkRecoveryEffects(t, pool, person, 0, 0)
	}
	require.NoError(t, store.PublishRecovery(ctx, original, current, rcTTL))
	move("rolled-back@example.invalid", false)
	_, err := pool.Exec(ctx, "UPDATE kaname.users SET email=email WHERE id=$1", string(person))
	require.NoError(t, err)
	require.Equal(t, current.AddressGeneration, read().AddressGeneration)
	more, err := peer.ProcessRecovery(ctx)
	require.NoError(t, err)
	require.True(t, more)
	checkRecoveryEffects(t, pool, person, 1, 1)
}

func TestRecoveryDispatchMigrationAndRuntime(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_recovery_dispatch.sql")
	for _, fresh := range []bool{false, true} {
		t.Run(map[bool]string{true: "fresh", false: "upgrade"}[fresh], func(t *testing.T) {
			initial := stage
			if !fresh {
				initial.version = previous
			}
			var r protocolRig
			if fresh {
				var owner *pg.Repository
				r, owner = writerProtocolRigWithRuntimeGrants(t, false, initial)
				created, err := owner.BootstrapMetadataAuthority(r.ctx, r.bundle, r.role)
				require.NoError(t, err)
				require.True(t, created)
			} else {
				r = writerProtocolRig(t, initial)
			}
			roleActorFiniteLogin(t, r)
			require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
			provider := historicalMigrationProvider(t, r, initial)
			restoreStagedMigrationAtCleanup(t, provider, stage.version)
			if !fresh {
				_, err := provider.UpTo(r.ctx, stage.version)
				require.NoError(t, err)
			}
			store := pg.NewHumanSessionRepo(r.runtime)
			consumeBlind := func() {
				t.Helper()
				called := false
				ok, outcome, err := store.ConsumeRecovery(r.ctx, func(context.Context, humansession.RecoveryIssuer, humansession.RecoveryTarget, time.Time, time.Time, time.Time) error {
					called = true
					return errors.New("unexpected delivery")
				})
				require.NoError(t, err)
				require.True(t, ok)
				require.False(t, called)
				require.Empty(t, outcome)
			}
			for _, mode := range []string{"Gen1", "FULL"} {
				t.Run(mode, func(t *testing.T) {
					var allowed, elevated bool
					require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
						bool_and(has_table_privilege(current_user,'kaname.recovery_dispatch',p)),
						has_table_privilege(current_user,'kaname.recovery_dispatch','TRUNCATE,REFERENCES,TRIGGER')
						FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) AS p`).Scan(&allowed, &elevated))
					require.True(t, allowed)
					require.False(t, elevated)
					_, err := r.runtime.Exec(r.ctx, "TRUNCATE TABLE kaname.recovery_dispatch")
					requireAccessDefinitionSQLState(t, err, "42501")
					_, err = r.runtime.Exec(r.ctx, "SELECT kaname.limit_worker_grants_v1(current_user::regrole)")
					requireAccessDefinitionSQLState(t, err, "42501")
					require.NoError(t, store.PublishRecovery(r.ctx, "missing@example.invalid", humansession.RecoveryTarget{}, rcTTL))
					_, err = provider.Down(r.ctx)
					require.ErrorContains(t, err, "drain recovery requests before rollback")
					consumeBlind()
					_, err = provider.Down(r.ctx)
					require.NoError(t, err)
					_, err = provider.UpTo(r.ctx, stage.version)
					require.NoError(t, err)
					require.NoError(t, store.PublishRecovery(r.ctx, "missing@example.invalid", humansession.RecoveryTarget{}, rcTTL))
					consumeBlind()
					if mode == "FULL" {
						t.Run("address-generation", func(t *testing.T) {
							generation, _ := historicalMigrationStage(t, "_recovery_address_generation.sql")
							_, err := provider.UpTo(r.ctx, generation.version)
							require.NoError(t, err)
							require.NoError(t, store.PublishRecovery(r.ctx, "missing@example.invalid", humansession.RecoveryTarget{}, rcTTL))
							_, err = provider.Down(r.ctx)
							require.ErrorContains(t, err, "drain recovery requests before removing address generations")
							consumeBlind()
							_, err = provider.Down(r.ctx)
							require.NoError(t, err)
							version, err := provider.GetDBVersion(r.ctx)
							require.NoError(t, err)
							fence, _ := historicalMigrationStage(t, "_delivery_fence.sql")
							require.Equal(t, fence.version, version, "address rollback bypassed delivery fencing")
							_, err = provider.Down(r.ctx)
							require.NoError(t, err)
							version, err = provider.GetDBVersion(r.ctx)
							require.NoError(t, err)
							require.Equal(t, stage.version, version)
						})
					}
				})
				if mode == "Gen1" {
					require.NoError(t, lifecycleOwner(r).CloseAuthorityBundle(r.ctx))
					fullContractActivate(t, r)
				}
			}
		})
	}
}

type recoveryPollProbe struct {
	humansession.RecoveryQueue
	afterConsume func(error)
}

func (q recoveryPollProbe) ConsumeRecovery(ctx context.Context, issue humansession.RecoveryIssue) (bool, humansession.RecoveryRequestOutcome, error) {
	processed, outcome, err := q.RecoveryQueue.ConsumeRecovery(ctx, issue)
	q.afterConsume(err)
	return processed, outcome, err
}

func TestRecoveryDispatchPollCancellation(t *testing.T) {
	pool := hsPool(t)
	for _, mode := range []string{"driver-cancel", "server-cancel", "statement-timeout"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			workerPool := pool
			switch mode {
			case "server-cancel":
				var err error
				workerPool, err = coredb.NewPool(ctx, pool.Config().ConnString())
				require.NoError(t, err)
				pgtest.ClosePoolAtEnd(t, workerPool)
			case "statement-timeout":
				cfg := pool.Config()
				cfg.ConnConfig.RuntimeParams["statement_timeout"] = "100ms"
				var err error
				workerPool, err = pgxpool.NewWithConfig(ctx, cfg)
				require.NoError(t, err)
				pgtest.ClosePoolAtEnd(t, workerPool)
			}
			holder, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = holder.Rollback(ctx) }()
			// The queue is empty, but its next poll cannot finish until the
			// worker is stopped or PostgreSQL times the statement out.
			_, err = holder.Exec(ctx, "LOCK TABLE kaname.recovery_dispatch IN ACCESS EXCLUSIVE MODE")
			require.NoError(t, err)

			bg, stop := context.WithCancel(ctx)
			defer stop()
			repo := pg.NewHumanSessionRepo(workerPool)
			obs := newRecoveryTimingObserver()
			result := make(chan error, 1)
			queue := recoveryPollProbe{repo, func(err error) {
				if mode == "statement-timeout" {
					// Deliver a real storage error after shutdown has begun.
					stop()
				}
				select {
				case result <- err:
				default:
				}
			}}
			uc, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
				Store: repo, Queue: queue, CodeTTL: rcTTL, Observer: obs, Sources: repo,
				SourcePace: recoveryTimingSourcePace, MailLimit: recoveryTimingMailLimit,
			})
			require.NoError(t, err)
			done := make(chan struct{})
			go func() { defer close(done); uc.RunRecovery(bg) }()
			if mode != "statement-timeout" {
				require.Eventually(t, func() bool {
					var waiting bool
					return pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks
						WHERE locktype='relation' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
						AND relation='kaname.recovery_dispatch'::regclass AND mode='RowShareLock' AND NOT granted)`).Scan(&waiting) == nil && waiting
				}, 3*time.Second, 10*time.Millisecond)
				stop()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("recovery poll did not stop")
			}
			select {
			case err = <-result:
			default:
				t.Fatal("worker stopped without polling the queue")
			}
			require.NoError(t, holder.Rollback(ctx))
			switch mode {
			case "statement-timeout":
				requireAccessDefinitionSQLState(t, err, "57014")
				require.ErrorContains(t, err, "statement timeout")
				require.Equal(t, 1, obs.count(humansession.RecoveryRequestStoreFailed))
			case "driver-cancel", "server-cancel":
				require.Zero(t, obs.count(humansession.RecoveryRequestStoreFailed), "stopping an empty poll cannot be a storage failure")
				require.ErrorIs(t, err, context.Canceled)
				if mode == "server-cancel" {
					requireAccessDefinitionSQLState(t, err, "57014")
				}
				deadline, cancel := context.WithDeadline(ctx, time.Time{})
				defer cancel()
				_, err = uc.ProcessRecovery(deadline)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Equal(t, 1, obs.count(humansession.RecoveryRequestStoreFailed), "attempt deadline remains observable")
			}
			require.Eventually(t, func() bool { return workerPool.Stat().AcquiredConns() == 0 }, time.Second, 10*time.Millisecond)
		})
	}
}

func TestRecoveryDispatchPollsWithoutWakeup(t *testing.T) {
	pool := hsPool(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	id := lmPeople(t, pool, "rdp", 1)[0]
	origin := recoveryReplica(t, pool, 3)
	peer := recoveryReplica(t, pool, 3)
	require.NoError(t, origin.Execute(ctx, humansession.RequestRecoveryInput{Email: "rdp-00@example.invalid"}))
	done := make(chan struct{})
	go func() { defer close(done); peer.RunRecovery(ctx) }()
	for n := 1; n <= 2; n++ {
		if n == 2 {
			require.NoError(t, origin.Execute(ctx, humansession.RequestRecoveryInput{Email: "rdp-00@example.invalid"}))
		}
		require.Eventually(t, func() bool {
			var count int
			return pool.QueryRow(ctx, "SELECT count(*) FROM invite_mail_outbox WHERE resource_id=$1", string(id)).Scan(&count) == nil && count == n
		}, 5*time.Second, 20*time.Millisecond)
		checkRecoveryEffects(t, pool, id, 1, n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("consumer did not stop")
	}
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, time.Second, 10*time.Millisecond)
}
