// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type verificationCost struct{ rows, reads int }
type verificationCostTrace struct {
	run     func(*pgx.Conn, pgx.TraceQueryStartData)
	probing bool
}

func (tr *verificationCostTrace) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if !tr.probing && (strings.Contains(q.SQL, verificationEntry) || isVerificationRebase(q.SQL) || strings.Contains(q.SQL, verificationLocalLock)) {
		tr.probing = true
		defer func() { tr.probing = false }()
		tr.run(c, q)
	}
	return ctx
}
func (*verificationCostTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Probe the caller's SQL on its owner-verified spool and signed RC transaction.
// Rewind even successful probes to discard any proposed continuation.
func probeVerificationCost(t *testing.T, r protocolRig, conn *pgx.Conn, q pgx.TraceQueryStartData, limits verificationCost) verificationCost {
	t.Helper()
	return probeVerificationCostAndCheckRejections(t, r, conn, q, limits, nil)
}

// afterRollback observes each probe after reverting to its savepoint and
// before another probe or the original statement executes.
func probeVerificationCostAndCheckRejections(t *testing.T, r protocolRig, conn *pgx.Conn, q pgx.TraceQueryStartData, limits verificationCost, afterRollback func(string)) verificationCost {
	t.Helper()
	probe := func(name string, rows, reads int) (verificationCost, error) {
		t.Helper()
		args := append([]any(nil), q.Args...)
		args[len(args)-2], args[len(args)-1] = rows, reads
		_, err := conn.Exec(r.ctx, "SAVEPOINT verify_budget")
		require.NoError(t, err)
		var cost verificationCost
		err = conn.QueryRow(r.ctx, "SELECT logical_rows,logical_reads FROM ("+q.SQL+") AS decision", args...).Scan(&cost.rows, &cost.reads)
		_, undo := conn.Exec(r.ctx, "ROLLBACK TO SAVEPOINT verify_budget")
		require.NoError(t, undo)
		if afterRollback != nil {
			afterRollback(name)
		}
		_, undo = conn.Exec(r.ctx, "RELEASE SAVEPOINT verify_budget")
		require.NoError(t, undo)
		return cost, err
	}
	cost, err := probe("configured", limits.rows, limits.reads)
	require.NoError(t, err)
	exact, err := probe("exact", cost.rows, cost.reads)
	require.NoError(t, err)
	require.Equal(t, cost, exact)
	_, err = probe("one_row_short", cost.rows-1, cost.reads)
	bindingVerificationSQLState(t, err, "54000")
	_, err = probe("one_read_short", cost.rows, cost.reads-1)
	bindingVerificationSQLState(t, err, "54000")
	t.Logf("exact budget rows=%d reads=%d, both one-short controls rejected", cost.rows, cost.reads)
	return cost
}

func TestBindingVerificationSharedBudget(t *testing.T) {
	for _, route := range []string{"local", "project"} {
		t.Run(route, func(t *testing.T) {
			var publisher, target bindingPublicationTarget
			var scope string
			f := newBindingLocalEpochFixture(t, false, func(r protocolRig) {
				scope = r.a
				if route == "project" {
					scope = r.b
					target = seedBindingPublicationTarget(t, r, r.a, "vbudget", "project")
				}
				publisher = seedBindingPublicationTarget(t, r, scope, "vbudgetpub", "project")
			})
			if route == "project" {
				f.id = target.binding
			}
			queue, claim := f.claim(t)
			peer := verificationPeer(t, f, 191)
			var prefix, remaining verificationCost
			var entries, rebases, guards int
			tr := &verificationCostTrace{}
			tr.run = func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
				t.Helper()
				if strings.Contains(q.SQL, verificationEntry) {
					entries++
					verificationCommitMixedPrefix(t, f, publisher.binding, scope, func() { confirmVerificationPeer(t, f, peer) })
					return
				}
				limits := verificationCost{q.Args[len(q.Args)-2].(int), q.Args[len(q.Args)-1].(int)}
				if isVerificationRebase(q.SQL) {
					rebases++
					prefix = probeVerificationCost(t, f.r, conn, q, limits)
					remaining = verificationCost{limits.rows - prefix.rows, limits.reads - prefix.reads}
					verificationAssertUnapplied(t, f.r, claim)
					if route == "project" {
						require.Contains(t, q.SQL, inviteRebaseCall)
						// 7 vector and catalog rows, 3 publications, sealed
						// registration, new account epoch, verification, lease,
						// and 3 follow-on rows. The ordinary confirmation needs no
						// invitation history reads.
						require.Equal(t, verificationCost{17, 23}, prefix)
					} else {
						require.Contains(t, q.SQL, verificationRebase)
						require.Equal(t, verificationCost{8, 15}, prefix)
					}
					return
				}
				guards++
				require.Equal(t, verificationCost{remaining.rows - 4, remaining.reads - 1}, limits, "four local catalog entries use the same budget")
				verificationRegister(t, f, "budget-late")
				suffix := probeVerificationCost(t, f.r, conn, q, limits)
				require.Equal(t, 8+14, suffix.reads, "local lock and second proof of the late registration")
				verificationAssertUnapplied(t, f.r, claim)
			}
			err := bindingStageEngine(t, f.r, tr).SweepBinding(seed.WithBindingClaim(f.r.ctx, claim), claim.ID)
			require.NoError(t, err)
			require.Equal(t, 1, entries)
			require.Equal(t, 1, rebases)
			var requested int64
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, "SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1", claim.ID).Scan(&requested))
			if route == "project" {
				require.Zero(t, guards)
				require.Equal(t, claim.Generation+1, requested, "only the real commit may create a continuation")
			} else {
				require.Equal(t, 1, guards)
				require.Equal(t, claim.Generation, requested)
				f.checkGroup(t, f.own, true)
				f.checkGroup(t, f.foreign, false)
			}
			verificationFinishClaim(t, f.r, queue, claim)
		})
	}
}

func TestBindingVerificationLostLease(t *testing.T) {
	for _, phase := range []string{"before_admission", "after_admission"} {
		t.Run(phase, func(t *testing.T) {
			f := newBindingLocalEpochFixture(t, false)
			old, claim := f.claim(t)
			peer := verificationPeer(t, f, 192)
			barriers := []string{verificationObserve}
			if phase == "after_admission" {
				barriers = append(barriers, verificationRebase)
			}
			sweep := startVerificationSweep(t, f.r, claim, false, barriers...)
			step := sweep.pause(t)
			confirmVerificationPeer(t, f, peer)
			if len(barriers) > 1 {
				close(step.resume)
				step = sweep.pause(t)
			}
			tag, err := f.r.admin.Exec(f.r.ctx, `UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second'
    WHERE binding_id=$1 AND lease_token=$2::uuid`, claim.ID, claim.Token)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			next := kanamepg.NewBindingWorkQueue(f.r.runtime, "verify-takeover")
			winner, err := claimDeltaTarget(t, f.r, next, claim.ID, time.Minute)
			require.NoError(t, err)
			require.Equal(t, claim.ID, winner.ID)
			require.Equal(t, claim.Generation, winner.Generation)
			require.NotEqual(t, claim.Token, winner.Token)
			close(step.resume)
			select {
			case <-sweep.done:
			case <-sweep.ctx.Done():
				t.Fatal(sweep.ctx.Err())
			}
			require.ErrorIs(t, sweep.err, seed.ErrBindingClaimLost)
			require.Equal(t, 1, sweep.censuses, "a lost lease must not spend another snapshot")
			require.Zero(t, sweep.applies)
			if phase == "after_admission" {
				pe := bindingVerificationSQLState(t, sweep.err, "40001")
				require.Equal(t, "kaname_binding_verification_lease_v1", pe.ConstraintName)
				require.Equal(t, 1, sweep.rebases)
			} else {
				require.Zero(t, sweep.rebases)
			}
			verificationAssertUnapplied(t, f.r, winner)
			require.Zero(t, stageCount(t, f.r, f.id))
			ok, err := old.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
			require.NoError(t, err)
			require.False(t, ok)
			err = bindingStageEngine(t, f.r, nil).SweepBinding(seed.WithBindingClaim(f.r.ctx, winner), winner.ID)
			require.NoError(t, err)
			verificationFinishClaim(t, f.r, next, winner)
			f.checkGroup(t, f.own, true)
			f.checkGroup(t, f.foreign, false)
		})
	}
}
