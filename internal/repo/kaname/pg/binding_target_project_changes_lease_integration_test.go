// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func targetProjectChangeEffects(t *testing.T, r protocolRig, c targetProjectChange) string {
	t.Helper()
	var rows string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT md5(jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(m) ORDER BY object_type,object_id,rule_fp) FROM ONLY kaname.access_binding_target_members m WHERE binding_id=$1),
		(SELECT jsonb_agg(to_jsonb(l) ORDER BY fga_user,relation,object,source,member_object_type,member_object_id) FROM ONLY kaname.access_binding_emitted_tuples l WHERE binding_id=$1),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM ONLY kaname.audit_outbox a WHERE event_payload->>'binding_id'=$1),
		(SELECT jsonb_agg(to_jsonb(f) ORDER BY id) FROM ONLY kaname.fga_outbox f
		  WHERE payload->>'user'=ANY($2::text[]) AND payload->>'object'=ANY($3::text[]))
	)::text)`, c.id, []string{"user:" + c.subject, "user:" + c.alternate},
		[]string{"project:" + c.f.project, "project:" + c.f.foreignProject, "project:" + c.sibling}).Scan(&rows))
	return rows
}

func targetProjectChangeExpireLease(t *testing.T, r protocolRig, c seed.BindingClaim) {
	t.Helper()
	targetProjectChangeOne(t, r, `UPDATE ONLY kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second'
		WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$3`, c.ID, c.Token, c.Generation)
}

func TestBindingTargetProjectChangesClaimFence(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	for _, tc := range []string{"expired-lease", "taken-over-uuid", "wrong-generation", "new-work-while-held", "cancel-before-commit"} {
		t.Run(tc, func(t *testing.T) {
			r, c := targetProjectChangesFixture(t, false, false)
			queue, claim := claimVerificationTarget(t, r, c.id)
			claim.Observation = &seed.BindingObservation{}
			before := targetProjectChangeEffects(t, r, c)
			worker := r
			workerCtx, cancel := context.WithCancel(r.ctx)
			defer cancel()
			worker.ctx = workerCtx
			if tc == "wrong-generation" {
				forged := claim
				forged.Generation++
				// Both generations have been requested. The same UUID still
				// belongs only to the generation actually leased.
				require.NoError(t, queue.RequestBinding(r.ctx, c.id, forged.Generation))
				trace := &targetProjectTrace{}
				err := bindingStageEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, forged), c.id)
				require.ErrorIs(t, err, seed.ErrBindingClaimLost)
				require.Len(t, trace.point, 1)
				requireTargetProjectPair(t, c.f, c.id, trace.point[0])
				require.Zero(t, trace.applies)
				require.Len(t, claim.Observation.Attempts, 1)
				verificationAssertUnapplied(t, r, claim)
				require.Equal(t, before, targetProjectChangeEffects(t, r, c))
				ok, err := queue.FinishBinding(r.ctx, forged, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.False(t, ok)
				require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, claim), c.id))
				verificationFinishClaim(t, r, queue, claim)
				assertProjectInviteWork(t, r, claim, forged.Generation, claim.Generation)
				assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)
				next, err := claimDeltaTarget(t, r, queue, c.id, time.Minute)
				require.NoError(t, err)
				require.Equal(t, c.id, next.ID)
				require.Equal(t, forged.Generation, next.Generation)
				require.NotEqual(t, claim.Token, next.Token)
				require.Empty(t, next.Applied)
				converged := targetProjectChangeEffects(t, r, c)
				require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, next), c.id))
				verificationFinishClaim(t, r, queue, next)
				assertProjectInviteWork(t, r, next, next.Generation, next.Generation)
				require.Equal(t, converged, targetProjectChangeEffects(t, r, c))
				return
			}
			pauses := []string{projectionWriterBegin}
			if tc == "cancel-before-commit" {
				pauses = append(pauses, "SET applied_generation=", "commit")
			}
			sweep, trace := startTargetProjectSweep(t, worker, claim, pauses...)
			writer := sweep.pause(t)
			require.Len(t, trace.point, 1)
			requireTargetProjectPair(t, c.f, c.id, trace.point[0])
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, before, targetProjectChangeEffects(t, r, c))

			peer := kanamepg.NewBindingWorkQueue(r.runtime, "target-project-changes-peer")
			requested := claim.Generation
			replacement := claim
			if tc == "expired-lease" || tc == "taken-over-uuid" || tc == "new-work-while-held" {
				requested++
				require.NoError(t, peer.RequestBinding(r.ctx, c.id, requested))
			}
			if tc == "expired-lease" || tc == "taken-over-uuid" {
				targetProjectChangeExpireLease(t, r, claim)
			}
			if tc == "taken-over-uuid" {
				var err error
				replacement, err = claimDeltaTarget(t, r, peer, c.id, time.Minute)
				require.NoError(t, err)
				require.Equal(t, claim.ID, replacement.ID)
				require.Equal(t, claim.Generation, replacement.Generation)
				require.NotEqual(t, claim.Token, replacement.Token)
				require.Empty(t, replacement.Applied)
				verificationAssertUnapplied(t, r, replacement)
			}
			close(writer.resume)
			if tc == "cancel-before-commit" {
				receipt := sweep.pause(t)
				close(receipt.resume)
				commit := sweep.pause(t)
				require.Equal(t, "commit", commit.sql)
				verificationAssertUnapplied(t, r, claim)
				require.Equal(t, before, targetProjectChangeEffects(t, r, c))
				cancel()
				close(commit.resume)
			}
			<-sweep.done
			require.Len(t, claim.Observation.Attempts, 1)
			require.Empty(t, trace.full)
			switch tc {
			case "new-work-while-held":
				require.NoError(t, sweep.err)
				require.Equal(t, 1, trace.applies)
				require.Equal(t, "target_v1", claim.Observation.Attempts[0].ProjectCensus)
				verificationFinishClaim(t, r, queue, claim)
			case "cancel-before-commit":
				require.ErrorIs(t, sweep.err, context.Canceled)
				require.Equal(t, 1, trace.applies)
				require.Empty(t, claim.Observation.Attempts[0].ProjectCensus)
				verificationAssertUnapplied(t, r, claim)
				require.Equal(t, before, targetProjectChangeEffects(t, r, c))
				require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, claim), c.id))
				verificationFinishClaim(t, r, queue, claim)
			case "expired-lease", "taken-over-uuid":
				require.ErrorIs(t, sweep.err, seed.ErrBindingClaimLost)
				require.Empty(t, claim.Observation.Attempts[0].ProjectCensus)
				require.Equal(t, before, targetProjectChangeEffects(t, r, c))
				ok, err := queue.RenewBinding(r.ctx, claim, time.Minute)
				require.NoError(t, err)
				require.False(t, ok)
				ok, err = queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.False(t, ok)
				if tc == "expired-lease" {
					replacement, err = claimDeltaTarget(t, r, peer, c.id, time.Minute)
					require.NoError(t, err)
					require.Equal(t, claim.ID, replacement.ID)
					require.Equal(t, claim.Generation, replacement.Generation)
					require.NotEqual(t, claim.Token, replacement.Token)
					require.Empty(t, replacement.Applied)
				}
				verificationAssertUnapplied(t, r, replacement)
				require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, replacement), c.id))
				require.Equal(t, "target-project-changes-peer", verificationFinishClaim(t, r, peer, replacement).worker)
			}
			assertProjectInviteWork(t, r, claim, requested, claim.Generation)
			assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)
			if requested > claim.Generation {
				next, err := claimDeltaTarget(t, r, peer, c.id, time.Minute)
				require.NoError(t, err)
				require.Equal(t, claim.ID, next.ID)
				require.Equal(t, requested, next.Generation)
				require.NotEqual(t, replacement.Token, next.Token)
				require.Empty(t, next.Applied)
				converged := targetProjectChangeEffects(t, r, c)
				require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, next), c.id))
				verificationFinishClaim(t, r, peer, next)
				assertProjectInviteWork(t, r, next, requested, requested)
				require.Equal(t, converged, targetProjectChangeEffects(t, r, c))
			}
		})
	}
}

func TestBindingTargetProjectChangesInactive(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	for _, tc := range []string{"suspended", "revoked", "binding-ttl"} {
		t.Run(tc, func(t *testing.T) {
			r, c := targetProjectChangesFixture(t, false, false)
			if tc == "binding-ttl" {
				targetProjectChangeOne(t, r, `UPDATE ONLY kaname.access_bindings SET expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1`, c.id)
			}
			queue, claim := claimVerificationTarget(t, r, c.id)
			claim.Observation = &seed.BindingObservation{}
			sweep, trace := startTargetProjectSweep(t, r, claim, projectionWriterBegin)
			writer := sweep.pause(t)
			require.Len(t, trace.point, 1)
			requireTargetProjectPair(t, c.f, c.id, trace.point[0])
			verificationAssertUnapplied(t, r, claim)
			assertTargetProjectChangesLedger(t, r, c, "", "")
			switch tc {
			case "suspended":
				setGen1Suspension(t, r, c.f.account, true)
			case "revoked":
				w, err := lifecycleOwner(r).Writer(r.ctx)
				require.NoError(t, err)
				defer policyFixtureRollback(w)
				b, err := w.AccessBindingsW().RevokeGuarded(r.ctx, c.id, domain.UserID(c.f.issuer))
				require.NoError(t, err)
				require.Equal(t, domain.AccessBindingStatusRevoked, b.Status)
				require.NoError(t, w.Commit(r.ctx))
			case "binding-ttl":
				var expires time.Time
				var live bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT expires_at, expires_at>clock_timestamp()
					FROM ONLY kaname.access_bindings WHERE id=$1`, c.id).Scan(&expires, &live))
				require.True(t, live)
				_, err := r.admin.Exec(r.ctx, `SELECT pg_sleep_until($1)`, expires.Add(time.Millisecond))
				require.NoError(t, err)
			}
			before := targetProjectChangeEffects(t, r, c)
			close(writer.resume)
			<-sweep.done
			switch tc {
			case "suspended":
				require.ErrorIs(t, sweep.err, kaname.ErrAccountReconcileSuspended)
				require.Len(t, claim.Observation.Attempts, 1)
				require.Empty(t, claim.Observation.Attempts[0].Conflict)
				require.Positive(t, trace.globalLocks)
				require.Empty(t, trace.conflicts)
				require.Empty(t, trace.full)
			case "revoked":
				require.NoError(t, sweep.err)
				require.Len(t, claim.Observation.Attempts, 2)
				require.Equal(t, "snapshot", claim.Observation.Attempts[0].Conflict)
				require.Len(t, trace.conflicts, 1)
				require.True(t, strings.HasPrefix(trace.conflicts[0], verificationGlobalLock))
				require.Empty(t, trace.full)
			case "binding-ttl":
				require.NoError(t, sweep.err)
				require.Len(t, claim.Observation.Attempts, 1)
				require.True(t, claim.Observation.Attempts[0].SkippedApply)
				require.Empty(t, trace.full)
			}
			require.Empty(t, claim.Observation.Attempts[0].ProjectCensus)
			require.Zero(t, trace.applies)
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, before, targetProjectChangeEffects(t, r, c))
			assertTargetProjectChangesLedger(t, r, c, "", "")
			assertTargetProjectChangesRead(t, r, c.subject, c.f.project, false)
			outcome := seed.BindingConvergeOutcomeConverged
			if tc == "suspended" {
				outcome = seed.BindingConvergeOutcomeDeferred
			}
			resolved, err := queue.AcknowledgeBinding(r.ctx, claim, outcome)
			require.NoError(t, err)
			require.Equal(t, outcome, resolved)
			duplicate, err := queue.FinishBinding(r.ctx, claim, outcome)
			require.NoError(t, err)
			require.False(t, duplicate)
			var completions int
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.binding_reconcile_completion
				WHERE binding_id=$1 AND generation=$2 AND outcome=$3`, c.id, claim.Generation, outcome).Scan(&completions))
			require.Equal(t, 1, completions)
			assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
			if tc != "suspended" {
				require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, c.id))
				require.Equal(t, before, targetProjectChangeEffects(t, r, c))
				assertTargetProjectChangesRead(t, r, c.subject, c.f.project, false)
				return
			}
			setGen1Suspension(t, r, c.f.account, false)
			nextQueue, next := claimVerificationTarget(t, r, c.id)
			require.Equal(t, claim.Generation+1, next.Generation)
			require.NotEqual(t, claim.Token, next.Token)
			require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, next), c.id))
			verificationFinishClaim(t, r, nextQueue, next)
			assertProjectInviteWork(t, r, next, next.Generation, next.Generation)
			assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)
			assertTargetProjectChangesRead(t, r, c.subject, c.f.project, true)
		})
	}
}

type targetProjectChangeCommitLoss struct {
	targetProjectTrace
	next   atomic.Pointer[operationExecutionReplyLoss]
	loss   *operationExecutionReplyLoss
	writer uint32
}

func (l *targetProjectChangeCommitLoss) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "SET applied_generation=") {
		l.writer = c.PgConn().PID()
	}
	if q.SQL == "commit" && l.writer == c.PgConn().PID() {
		l.next.Store(l.loss)
	}
	return l.targetProjectTrace.TraceQueryStart(ctx, c, q)
}

func TestBindingTargetProjectChangesCommitReply(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r, c := targetProjectChangesFixture(t, false, false)
	queue, claim := claimVerificationTarget(t, r, c.id)
	claim.Observation = &seed.BindingObservation{}
	before := targetProjectChangeEffects(t, r, c)
	loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: r.ctx}
	release := sync.OnceFunc(func() { close(loss.release) })
	defer release()
	trace := &targetProjectChangeCommitLoss{loss: loss}
	cfg := r.runtime.Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: &trace.next}, nil
	}
	worker := r
	worker.runtime = openSecretSweepReplica(t, cfg)
	engine := bindingStageEngine(t, worker, trace)
	done := make(chan error, 1)
	go func() { done <- engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), c.id) }()
	select {
	case <-loss.reached:
	case err := <-done:
		t.Fatalf("writer did not reach COMMIT: %v", err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var committed bool
		if assert.NoError(ct, r.runtime.QueryRow(r.ctx, `SELECT applied_generation=$2 AND applied_result='converged'
			AND completed<$2 AND lease_token=$3::uuid AND lease_generation=$2
			FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1`, c.id, claim.Generation, claim.Token).Scan(&committed)) {
			assert.True(ct, committed)
		}
	}, 5*time.Second, 20*time.Millisecond)
	committed := targetProjectChangeEffects(t, r, c)
	require.NotEqual(t, before, committed)
	assertTargetProjectChangesLedger(t, r, c, c.subject, c.f.project)
	release()
	select {
	case err := <-done:
		require.ErrorIs(t, err, iamerr.ErrUnavailable)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	require.Len(t, trace.point, 1)
	requireTargetProjectPair(t, c.f, c.id, trace.point[0])
	require.Empty(t, trace.full)
	require.Equal(t, 1, trace.applies)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Empty(t, claim.Observation.Attempts[0].ProjectCensus)

	peer := kanamepg.NewBindingWorkQueue(r.runtime, "target-project-commit-peer")
	require.NoError(t, peer.RequestBinding(r.ctx, c.id, claim.Generation+1))
	targetProjectChangeExpireLease(t, r, claim)
	recovered, err := claimDeltaTarget(t, r, peer, c.id, time.Minute)
	require.NoError(t, err)
	require.Equal(t, claim.ID, recovered.ID)
	require.Equal(t, claim.Generation, recovered.Generation)
	require.NotEqual(t, claim.Token, recovered.Token)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, recovered.Applied)
	require.Equal(t, "target-project-commit-peer", verificationFinishClaim(t, r, peer, recovered).worker)
	assertProjectInviteWork(t, r, claim, claim.Generation+1, claim.Generation)
	stale, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.False(t, stale)
	require.Equal(t, committed, targetProjectChangeEffects(t, r, c))
	next, err := claimDeltaTarget(t, r, peer, c.id, time.Minute)
	require.NoError(t, err)
	require.Equal(t, c.id, next.ID)
	require.Equal(t, claim.Generation+1, next.Generation)
	require.Empty(t, next.Applied)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, next), c.id))
	verificationFinishClaim(t, r, peer, next)
	assertProjectInviteWork(t, r, next, next.Generation, next.Generation)
	require.Equal(t, committed, targetProjectChangeEffects(t, r, c))
}
