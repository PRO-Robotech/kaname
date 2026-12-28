// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestBindingProjectionBudget(t *testing.T) {
	f := newProjectProjectionFixture(t)
	inventory := f.inventory(t)
	r := f.request(t)
	prior, priorAudits := bindingRejectionEffects(t, r, f.binding)
	require.Empty(t, prior)
	require.Empty(t, priorAudits)
	queue, claim := claimVerificationTarget(t, r, f.binding)
	claim.Observation = &seed.BindingObservation{}

	// One witnessed invitation costs 41 rows and 35 reads through the
	// history, lease, and follow-on checks. Both rejected coordinates overlap
	// the original census. The projection also charges four snapshot and
	// catalog rows, one event, two objects, one membership, two four-branch
	// certificates, and five reads.
	exact := verificationCost{rows: 41 + 16, reads: 35 + 5}
	// The lease and follow-on checks come after the private verifier and cost
	// four rows and five reads. Remove those charges to reach its own bounds.
	const receiptRows, receiptReads = 4, 5
	const followOnLimit = "binding publication follow-on budget exceeded"
	trials := []struct {
		name    string
		budget  verificationCost
		message string
	}{
		{"exact", exact, ""},
		{"one-row-short", verificationCost{exact.rows - 1, exact.reads}, followOnLimit},
		{"one-read-short", verificationCost{exact.rows, exact.reads - 1}, followOnLimit},
		{"projection-one-row-short", verificationCost{exact.rows - receiptRows - 1, exact.reads},
			"binding confirmation certificate budget exceeded"},
		{"projection-one-read-short", verificationCost{exact.rows, exact.reads - receiptReads - 1},
			"binding confirmation projection read budget exceeded"},
	}

	var newborn string
	var originalEpochs []byte
	var admissions int
	trace := &originalBindingClaimTrace{}
	trace.cost.run = func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
		if strings.Contains(q.SQL, verificationEntry) {
			admissions++
			require.Equal(t, 1, admissions)
			require.Equal(t, "global", q.Args[0])
			require.Len(t, trace.captures, 1)
			checkOriginalClaimCapture(t, trace.captures[0], f.binding, inventory.coords, inventory.sources)
			r := f.request(t)
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT kaname.authority_binding_epoch_read(NULL::text[])`).Scan(&originalEpochs))

			out := registerProjectInviteUser(t, f.request(t), f.registrar, "projection-pending-3@example.invalid")
			require.True(t, out.Invited)
			require.Equal(t, domain.InviteStatusPending, out.View.User.InviteStatus)
			require.NotEqual(t, f.tenant, string(out.View.User.AccountID))
			for _, coordinate := range []originalBindingCoord{
				{"iam.account", string(out.View.User.AccountID)},
				{"iam.user", string(out.View.User.ID)},
			} {
				require.Contains(t, inventory.coords, coordinate)
				require.True(t, slices.ContainsFunc(inventory.rejected, func(key [4]string) bool {
					return key[2] == coordinate.Type && key[3] == coordinate.ID
				}), "both overlapping coordinates must be rejected by the independent census")
			}

			delta := activateProjectInvite(t, f.admissionRequest(t), out, true)
			require.Equal(t, string(out.View.User.AccountID), delta.home)
			newborn = delta.project
			require.NotContains(t, inventory.coords, originalBindingCoord{"iam.project", newborn})
			return
		}

		require.Contains(t, q.SQL, projectionRebaseCall)
		require.Equal(t, 1, trace.rebases)
		require.Equal(t, string(f.binding), q.Args[0])
		require.Nil(t, q.Args[1])
		require.JSONEq(t, string(originalEpochs), string(q.Args[2].([]byte)))
		require.Equal(t, claim.Generation, q.Args[3])
		require.Equal(t, claim.Token, q.Args[4])

		configured := originalBindingQueryBudget(q)
		require.GreaterOrEqual(t, configured.rows, exact.rows)
		require.GreaterOrEqual(t, configured.reads, exact.reads)
		trace.afterRebase = verificationCost{configured.rows - exact.rows, configured.reads - exact.reads}
		for _, trial := range trials {
			require.True(t, t.Run(trial.name, func(t *testing.T) {
				r := f.request(t)
				args := slices.Clone(q.Args)
				args[len(args)-2], args[len(args)-1] = trial.budget.rows, trial.budget.reads
				// Use the current signed transaction and RR spool. Even
				// the successful probe must undo its proposed follow-on.
				_, err := conn.Exec(r.ctx, "SAVEPOINT projection_budget")
				require.NoError(t, err)
				var actual verificationCost
				err = conn.QueryRow(r.ctx, "SELECT logical_rows,logical_reads FROM ("+q.SQL+") AS decision", args...).
					Scan(&actual.rows, &actual.reads)
				_, undo := conn.Exec(r.ctx, "ROLLBACK TO SAVEPOINT projection_budget")
				require.NoError(t, undo)
				_, release := conn.Exec(r.ctx, "RELEASE SAVEPOINT projection_budget")
				require.NoError(t, release)
				if trial.message == "" {
					require.NoError(t, err)
					require.Equal(t, exact, actual)
					t.Logf("exact shared cost rows=%d reads=%d", actual.rows, actual.reads)
				} else {
					pgErr := bindingVerificationSQLState(t, err, "54000")
					require.Equal(t, trial.message, pgErr.Message)
					if strings.HasPrefix(trial.name, "projection-") {
						require.Contains(t, pgErr.Where, "_authority_binding_confirm_projection_v1")
					}
				}

				// Check the original transaction as well as committed state:
				// a leaked follow-on would not yet be visible on another pool.
				var requested int64
				require.NoError(t, conn.QueryRow(r.ctx, `SELECT requested FROM ONLY kaname.binding_reconcile_work
					WHERE binding_id=$1 AND lease_token=$2::uuid`, f.binding, claim.Token).Scan(&requested))
				require.Equal(t, claim.Generation, requested)
				verificationAssertUnapplied(t, r, claim)
				members, audits := bindingRejectionEffects(t, r, f.binding)
				require.Empty(t, members)
				require.Empty(t, audits)
				f.requireRights(t, r, newborn)
			}))
		}
	}

	r = f.request(t)
	engine := bindingStageEngine(t, r, trace)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), f.binding))
	require.Equal(t, 1, admissions)
	require.Equal(t, 1, trace.censuses)
	require.Equal(t, 1, trace.rebases)
	require.Len(t, trace.captureBudgets, 1)
	require.Empty(t, trace.conflicts)
	require.Equal(t, 1, trace.applies)
	require.Equal(t, []verificationCost{trace.afterRebase}, trace.prepareBudgets,
		"the ordinary prepare must receive only the remainder of the shared budget")
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v5", claim.Observation.Attempts[0].ProjectVerifier)

	f.requireEffects(t, inventory, prior)
	f.requireRights(t, f.request(t), newborn)
	verificationFinishClaim(t, f.request(t), queue, claim)
	assertProjectInviteWork(t, f.request(t), claim, claim.Generation+1, claim.Generation)
	current := f.inventory(t)
	require.Contains(t, current.coords, originalBindingCoord{"iam.project", newborn})
	f.finishNextWorker(t, claim, claim.Generation+1, "v5", current)
	f.requireEffects(t, current, prior)
	f.requireRights(t, f.request(t), newborn)
}
