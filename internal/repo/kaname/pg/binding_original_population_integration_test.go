// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type originalBindingCoord struct {
	Type string
	ID   string
}

type originalBindingSource struct {
	Kind int
	originalBindingCoord
	Projection string
}

// TestBindingOriginalProjectPopulation reproduces the selected project binding
// from the PostgreSQL 16 profile of kaname#1262.
func TestBindingOriginalProjectPopulation(t *testing.T) {
	const invitations, projects, freshRegistrations = 420, 43, 30
	var creator, creatorHome, foreignProject string
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		for i := range projects - freshRegistrations {
			name := fmt.Sprintf("op-prj%02d", i)
			user, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, name)
			project := kac127SeedProject(t, r.ctx, r.admin, account, name)
			if i == 0 {
				creator, creatorHome, foreignProject = user, account, project
			}
		}
		const inviteAccounts = 6
		for i := range inviteAccounts {
			inviter, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("op-inv%02d", i))
			const perAccount = invitations / inviteAccounts
			_, err := r.admin.Exec(r.ctx, `WITH invited AS (
    INSERT INTO kaname.users(id,account_id,external_id,email,invite_status,invited_by,invite_expires_at)
    SELECT 'usr'||lpad(n::text,17,'0'),$1,'','original-pending-'||n||'@example.invalid','PENDING',$2,now()+interval '7 days'
    FROM generate_series($3::integer,$4::integer) n RETURNING id,account_id
)
INSERT INTO kaname.fga_outbox(event_type,payload)
SELECT 'fga.tuple.write',jsonb_build_object('user','account:'||account_id,'relation','account','object','iam_user:'||id)
FROM invited`, account, inviter, i*perAccount, (i+1)*perAccount-1)
			require.NoError(t, err)
		}
	})
	base := context.WithoutCancel(world.r.ctx)
	r := bindingFunctionalRequestRig(t, world.r, base)
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	register := func(email string, invited bool) domain.UserID {
		t.Helper()
		req := bindingFunctionalRequestRig(t, r, base)
		out, err := registrar.Execute(req.ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		require.NoError(t, store.err)
		require.NoError(t, err)
		require.Equal(t, invited, out.Invited)
		return out.View.User.ID
	}
	user := register("original-owner-0@example.invalid", false)
	for i := 1; i < freshRegistrations; i++ {
		register(fmt.Sprintf("original-owner-%d@example.invalid", i), false)
	}
	for i := range 3 {
		register(fmt.Sprintf("original-pending-%d@example.invalid", i), true)
	}

	r = bindingFunctionalRequestRig(t, r, base)
	var pending, pendingTotal, projectCount, activeBindings int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
    (SELECT count(*) FROM kaname.users u JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
        WHERE u.email LIKE 'original-pending-%' AND u.invite_status='PENDING' AND m.state='PENDING'),
    (SELECT count(*) FROM kaname.users WHERE invite_status='PENDING'),
    (SELECT count(*) FROM kaname.projects),
    (SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE')`).Scan(&pending, &pendingTotal, &projectCount, &activeBindings))
	require.Equal(t, invitations, pending)
	require.Equal(t, invitations+1, pendingTotal, "the base fixture has one additional pending user")
	require.Equal(t, projects, projectCount)
	require.Equal(t, 65, activeBindings)

	var binding domain.AccessBindingID
	var project, tenant string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT b.id,p.id,p.account_id
    FROM kaname.access_bindings b JOIN kaname.projects p ON p.id=b.resource_id
    WHERE b.subject_id=$1 AND b.role_id=$2 AND b.resource_type='project'
      AND b.status='ACTIVE' AND b.target='{"allInScope":true}'::jsonb`, user, domain.ClusterAdminRoleID).Scan(&binding, &project, &tenant))
	coords, sources, rejected, expectedAudits := originalBindingInventory(t, r, binding, project, tenant)
	require.Len(t, coords, 683)
	require.Len(t, sources, 1206)
	require.NotEmpty(t, rejected)

	const readLimit, rowLimit = 4096, 100000
	var budget relverdict.AdministrativeReadBudget
	require.Equal(t, readLimit, budget.RemainingReads())
	require.Equal(t, rowLimit, budget.RemainingRows())
	trace := &capturedGroupTrace{}
	engine := bindingStageEngine(t, r, trace)
	var previousMembers []bindingRejectionMember
	for i, pass := range []struct {
		name string
		run  func(context.Context, domain.AccessBindingID) error
	}{{"sweep", engine.SweepBinding}, {"converge", engine.ConvergeBinding}} {
		t.Run(pass.name, func(t *testing.T) {
			req := bindingFunctionalRequestRig(t, r, base)
			require.NoError(t, pass.run(req.ctx, binding))
			require.Equal(t, i+1, trace.captureCalls)
			require.Equal(t, i+1, trace.prepareCalls)
			require.Zero(t, trace.failures)
			require.Positive(t, trace.beforePrepareReads)
			require.Less(t, trace.beforePrepareReads, trace.beforeRRReads, "prepare carries forward the reads already charged")
			require.Less(t, trace.beforeRRReads, readLimit)
			require.Positive(t, trace.beforePrepareRows)
			require.Less(t, trace.beforePrepareRows, trace.beforeRRRows)
			require.Less(t, trace.beforeRRRows, rowLimit)

			var capture struct {
				Binding     domain.AccessBindingID
				Converge    bool
				Coordinates []originalBindingCoord
				Sources     []originalBindingSource
			}
			require.NoError(t, json.Unmarshal(trace.payload, &capture))
			require.Equal(t, binding, capture.Binding)
			require.Equal(t, i > 0, capture.Converge)
			require.ElementsMatch(t, coords, capture.Coordinates)
			require.ElementsMatch(t, sources, capture.Sources)

			members, audits := bindingRejectionEffects(t, req, binding)
			keys := make([][4]string, 0, len(members))
			for _, member := range members {
				keys = append(keys, member.Key)
			}
			require.ElementsMatch(t, rejected, keys)
			require.ElementsMatch(t, expectedAudits, audits)
			if i > 0 {
				require.ElementsMatch(t, previousMembers, members, "steady rejections preserve physical row versions")
			}
			previousMembers = members
			require.True(t, ledgerHasTuple(t, req.ctx, req.runtime, binding, "user:"+string(user), "admin", "project:"+project))
			var rejectedTuples int
			require.NoError(t, req.admin.QueryRow(req.ctx, `SELECT count(*)
    FROM kaname.access_binding_emitted_tuples e JOIN kaname.access_binding_target_members m
        ON (m.binding_id,m.object_type,m.object_id)=(e.binding_id,e.member_object_type,e.member_object_id)
    WHERE e.binding_id=$1 AND m.verification_status='REJECTED'`, binding).Scan(&rejectedTuples))
			require.Zero(t, rejectedTuples)
		})
	}
	require.False(t, t.Failed(), "both passes must succeed before testing a spent budget")

	r = bindingFunctionalRequestRig(t, r, base)
	tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(r.ctx) }()
	_, err = tx.Exec(r.ctx, `SELECT * FROM kaname.authority_binding_stage_sequence_capture_v3(
    $1::jsonb,NULL::text[],kaname.authority_binding_epoch_read(NULL::text[]),$2,0)`, trace.payload, trace.beforeRRRows)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "54000", pgErr.Code)
	require.NoError(t, tx.Rollback(r.ctx))

	// A steady unclaimed sweep gives the same RR proposal without the queued
	// capability lookup, so the budget debit is visible at the capture boundary.
	r = bindingFunctionalRequestRig(t, r, base)
	steady := &capturedGroupTrace{}
	require.NoError(t, bindingStageEngine(t, r, steady).SweepBinding(r.ctx, binding))
	require.Equal(t, 1, steady.captureCalls)
	require.Zero(t, steady.failures)
	checkOriginalClaimCapture(t, steady.payload, binding, coords, sources)

	for _, scenario := range []string{"claimed_sweep", "claimed_sweep_with_account_create"} {
		t.Run(scenario, func(t *testing.T) {
			req := bindingFunctionalRequestRig(t, r, base)
			queue, claim := claimVerificationTarget(t, req, binding)
			claim.Observation = &seed.BindingObservation{}
			verificationAssertUnapplied(t, req, claim)
			overlap := scenario == "claimed_sweep_with_account_create"
			var entries int
			var createdProject string
			currentCoords, currentSources := coords, sources
			currentRejected, currentAudits := rejected, expectedAudits
			trace := &originalBindingClaimTrace{}
			trace.cost.run = func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
				t.Helper()
				if strings.Contains(q.SQL, verificationEntry) {
					entries++
					require.Equal(t, "global", q.Args[0])
					require.Len(t, trace.captures, entries)
					checkOriginalClaimCapture(t, trace.captures[entries-1], binding, currentCoords, currentSources)
					verificationAssertUnapplied(t, req, claim)
					if !overlap {
						return
					}
					if entries == 1 {
						var barrier stageQueryBarrier
						barrier.pid.Store(conn.PgConn().PID())
						stageAssertBeforeEntry(t, req, &barrier)
						w := world
						w.r = bindingFunctionalRequestRig(t, req, base)
						w.ctx = w.r.ctx
						w.ops = operations.NewRepo(w.r.runtime, "kaname")
						meta := createProjectBirthAccount(t, w, seat, creator)
						createdProject = meta.GetDefaultProjectId()
						var keys []string
						var ownerBinding string
						require.NoError(t, req.admin.QueryRow(req.ctx, `SELECT d.keys,b.id
							FROM ONLY kaname_reconcile.binding_account_create_delta d
							JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=d.keys[2]
								AND b.xmin=d.xmin AND b.role_id=$2 AND b.subject_id=$3
							WHERE d.keys[2]=$1`, meta.GetAccountId(), domain.OwnerRoleID, creator).Scan(&keys, &ownerBinding))
						require.Equal(t, []string{creator, meta.GetAccountId(), createdProject, ownerBinding, creatorHome}, keys)
						checkVerificationAccess(t, req, creator, "v_delete", "account:"+meta.GetAccountId(), "account:"+req.a)
						require.Contains(t, coords, originalBindingCoord{"iam.user", creator})
						require.Contains(t, coords, originalBindingCoord{"iam.account", creatorHome})
						require.NotContains(t, coords, originalBindingCoord{"iam.account", meta.GetAccountId()})
						require.NotContains(t, coords, originalBindingCoord{"iam.project", createdProject})
						require.NotContains(t, coords, originalBindingCoord{"iam.accessBinding", ownerBinding})

						currentCoords, currentSources, currentRejected, currentAudits = originalBindingInventory(t, req, binding, project, tenant)
						require.Len(t, currentCoords, 686)
						require.Len(t, currentSources, 1210)
						require.Len(t, currentRejected, len(rejected)+3)
						require.Len(t, currentAudits, len(expectedAudits)+3)
						return
					}
					require.Equal(t, 2, entries)
					require.Len(t, trace.conflicts, 1)
					require.Contains(t, trace.conflicts[0], projectionRebaseCall)
					require.Zero(t, trace.applies)
					var requested int64
					require.NoError(t, req.runtime.QueryRow(req.ctx, `SELECT requested FROM kaname.binding_reconcile_work
						WHERE binding_id=$1`, binding).Scan(&requested))
					require.Equal(t, claim.Generation, requested)
					checkOriginalClaimEffects(t, req, binding, user, project, createdProject, rejected, expectedAudits, previousMembers)
					return
				}

				require.Contains(t, q.SQL, projectionRebaseCall)
				require.Equal(t, string(binding), q.Args[0])
				require.Nil(t, q.Args[1])
				require.Equal(t, claim.Generation, q.Args[3])
				require.Equal(t, claim.Token, q.Args[4])
				limits := originalBindingQueryBudget(q)
				if overlap && entries == 1 {
					probeOriginalBindingStaleRebase(t, req, conn, q, limits)
					return
				}
				cost := probeVerificationCost(t, req, conn, q, limits)
				require.Equal(t, verificationCost{rows: 7, reads: 12}, cost)
				trace.afterRebase = verificationCost{rows: limits.rows - cost.rows, reads: limits.reads - cost.reads}
			}

			engine := bindingStageEngine(t, req, trace)
			require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(req.ctx, claim), binding))
			attempts := 1
			if overlap {
				attempts = 2
			}
			require.Equal(t, attempts, entries)
			require.Equal(t, attempts, trace.censuses)
			require.Equal(t, attempts, trace.capabilities)
			require.Equal(t, attempts, trace.rebases)
			require.Len(t, trace.conflicts, attempts-1)
			require.Equal(t, 1, trace.applies)
			require.Len(t, trace.captureBudgets, attempts)
			// Count the v4 chain and the three projection routines.
			const catalogRows = 31
			require.Equal(t, verificationCost{rows: steady.beforeRRRows - catalogRows, reads: steady.beforeRRReads - 1},
				trace.captureBudgets[0], "charge all catalog candidates and one actual lookup")
			require.Equal(t, []verificationCost{trace.afterRebase}, trace.prepareBudgets)
			require.Positive(t, trace.afterRebase.reads)
			require.Less(t, trace.afterRebase.reads, readLimit)

			require.Len(t, claim.Observation.Attempts, attempts)
			if overlap {
				require.Empty(t, claim.Observation.Attempts[0].ProjectVerifier)
			}
			require.Equal(t, "v5", claim.Observation.Attempts[attempts-1].ProjectVerifier)
			verificationFinishClaim(t, req, queue, claim)
			var requested, completed int64
			require.NoError(t, req.runtime.QueryRow(req.ctx, `SELECT requested,completed FROM kaname.binding_reconcile_work
				WHERE binding_id=$1`, binding).Scan(&requested, &completed))
			require.Equal(t, claim.Generation, requested)
			require.Equal(t, claim.Generation, completed)
			foreign := foreignProject
			if overlap {
				foreign = createdProject
			}
			checkOriginalClaimEffects(t, req, binding, user, project, foreign, currentRejected, currentAudits, previousMembers)
			t.Logf("coordinates=%d sources=%d capability_rows=%d capability_reads=1 reads_before_prepare=%d acknowledged_generation=%d",
				len(currentCoords), len(currentSources), catalogRows, readLimit-trace.afterRebase.reads, claim.Generation)
		})
	}

	t.Run("kind_project_ack", func(t *testing.T) {
		// Use the exact SQL shipped with the two Kind transitions. Only
		// registered synthetic addresses in this database are in scope.
		req := bindingFunctionalRequestRig(t, r, base)
		request, err := os.ReadFile("../../../../operator/test/kind/pg-project-request.sql")
		require.NoError(t, err)
		ack, err := os.ReadFile("../../../../operator/test/kind/pg-project-ack.sql")
		require.NoError(t, err)
		// Carry the submission-time pass through to the exact Kind reader.
		// Neither of these requests is attached to a pass at submission.
		type projectTickets map[string]json.RawMessage
		withoutPass := func(generation int64) json.RawMessage {
			return json.RawMessage(fmt.Sprintf(`{"ordinal":1,"generation":"%d","pass_id":null}`, generation))
		}
		var tickets projectTickets
		require.NoError(t, req.admin.QueryRow(req.ctx, string(request),
			[]string{"original-owner-0@example.invalid", "absent@example.invalid"}).Scan(&tickets))
		require.Empty(t, tickets)
		require.NoError(t, req.admin.QueryRow(req.ctx, string(request), []string{"original-owner-0@example.invalid"}).Scan(&tickets))
		require.Len(t, tickets, 1)
		require.NotEmpty(t, tickets[string(binding)])
		queue := kanamepg.NewBindingWorkQueue(req.runtime, "api-fixture")
		claim, err := claimDeltaTarget(t, req, queue, binding, time.Minute)
		require.NoError(t, err)
		require.Equal(t, binding, claim.ID)
		require.JSONEq(t, string(withoutPass(claim.Generation)), string(tickets[string(binding)]))
		read := func(requested projectTickets) string {
			var report json.RawMessage
			require.NoError(t, req.runtime.QueryRow(req.ctx, string(ack), requested).Scan(&report))
			return string(report)
		}
		pending := func(generation int64) string {
			return fmt.Sprintf(`[{"ordinal":1,"generation":"%d","worker":null,"verifier":null,"source":"unresolved","status":"pending"}]`, generation)
		}
		converged := func(generation int64, source string) string {
			return fmt.Sprintf(`[{"ordinal":1,"generation":"%d","worker":"api-fixture","verifier":"v5","source":%q,"status":"converged"}]`, generation, source)
		}
		require.JSONEq(t, pending(claim.Generation), read(tickets))
		claim.Observation = &seed.BindingObservation{}
		require.NoError(t, bindingStageEngine(t, req, nil).SweepBinding(seed.WithBindingClaim(req.ctx, claim), binding))
		require.JSONEq(t, pending(claim.Generation), read(tickets))
		verificationFinishClaim(t, req, queue, claim)
		require.JSONEq(t, converged(claim.Generation, "selector"), read(tickets))
		require.JSONEq(t, pending(claim.Generation+1), read(projectTickets{string(binding): withoutPass(claim.Generation + 1)}))

		// A subsequent full pass absorbs an independent request. The
		// completion is real, but it must not prove an ordinary sweep.
		require.NoError(t, req.admin.QueryRow(req.ctx, string(request), []string{"original-owner-0@example.invalid"}).Scan(&tickets))
		require.Len(t, tickets, 1)
		require.JSONEq(t, string(withoutPass(claim.Generation+1)), string(tickets[string(binding)]))
		pass, err := queue.StartBindingPass(req.ctx, "startup", time.Hour)
		require.NoError(t, err)
		require.NotEmpty(t, pass.ID)
		lock, err := req.admin.Begin(req.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, lock)
		_, err = lock.Exec(req.ctx, `SELECT FROM kaname.binding_reconcile_work
			WHERE binding_id<>$1 ORDER BY binding_id FOR UPDATE`, binding)
		require.NoError(t, err)
		full, err := queue.ClaimBinding(req.ctx, time.Minute)
		require.NoError(t, err)
		require.NoError(t, lock.Rollback(req.ctx))
		require.Equal(t, binding, full.ID)
		require.Equal(t, pass.ID, full.Pass)
		require.Equal(t, claim.Generation+2, full.Generation)
		full.Observation = &seed.BindingObservation{}
		require.NoError(t, bindingStageEngine(t, req, nil).ConvergeBinding(seed.WithBindingClaim(req.ctx, full), binding))
		verificationFinishClaim(t, req, queue, full)
		require.JSONEq(t, converged(claim.Generation+1, "p8"), read(tickets))
	})
}

type originalBindingClaimTrace struct {
	verificationIntervalTrace
	cost                           verificationCostTrace
	capabilities                   int
	captureBudgets, prepareBudgets []verificationCost
	afterRebase                    verificationCost
}

func (tr *originalBindingClaimTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if tr.cost.probing {
		return ctx
	}
	switch {
	case strings.Contains(q.SQL, "kaname._authority_binding_record_account_create_v1()"):
		if len(q.Args) == 25 && q.Args[13] == bindingAccountCreateVerifier &&
			q.Args[16] == bindingInviteConfirmationVerifier &&
			q.Args[19] == "kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)" &&
			q.Args[21] == "kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)" &&
			q.Args[23] == "kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)" {
			tr.capabilities++
		}
	case strings.Contains(q.SQL, projectionCaptureCall):
		tr.captureBudgets = append(tr.captureBudgets, originalBindingQueryBudget(q))
	case strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_sequence_prepare_v3("):
		tr.prepareBudgets = append(tr.prepareBudgets, originalBindingQueryBudget(q))
	}
	ctx = tr.verificationIntervalTrace.TraceQueryStart(ctx, conn, q)
	return tr.cost.TraceQueryStart(ctx, conn, q)
}

func (tr *originalBindingClaimTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	if !tr.cost.probing {
		tr.verificationIntervalTrace.TraceQueryEnd(ctx, conn, q)
	}
}

func originalBindingQueryBudget(q pgx.TraceQueryStartData) verificationCost {
	last := len(q.Args) - 1
	return verificationCost{rows: q.Args[last-1].(int), reads: q.Args[last].(int)}
}

func probeOriginalBindingStaleRebase(t *testing.T, r protocolRig, conn *pgx.Conn, q pgx.TraceQueryStartData, limits verificationCost) {
	t.Helper()
	// Seven vector/catalog rows, one birth row, one new epoch. The verifier
	// spends 12 base reads, 6 interval reads and 2 account birth reads before
	// it rejects the intersecting dependencies.
	const rows, reads = 9, 20
	require.GreaterOrEqual(t, limits.rows, rows)
	require.GreaterOrEqual(t, limits.reads, reads)
	for _, trial := range []struct {
		budget verificationCost
		code   string
	}{
		{verificationCost{rows: rows - 1, reads: reads}, "54000"},
		{verificationCost{rows: rows, reads: reads - 1}, "54000"},
		{verificationCost{rows: rows, reads: reads}, "40001"},
	} {
		args := append([]any(nil), q.Args...)
		args[len(args)-2], args[len(args)-1] = trial.budget.rows, trial.budget.reads
		_, err := conn.Exec(r.ctx, "SAVEPOINT original_binding_stale_rebase")
		require.NoError(t, err)
		_, rebaseErr := conn.Exec(r.ctx, q.SQL, args...)
		_, err = conn.Exec(r.ctx, "ROLLBACK TO SAVEPOINT original_binding_stale_rebase")
		require.NoError(t, err)
		_, err = conn.Exec(r.ctx, "RELEASE SAVEPOINT original_binding_stale_rebase")
		require.NoError(t, err)
		pgErr := bindingVerificationSQLState(t, rebaseErr, trial.code)
		if trial.code == "40001" {
			require.Equal(t, "binding stage changed", pgErr.Message)
		}
	}
	t.Logf("account creation intersection proved with rows=%d reads=%d, both one-short controls rejected", rows, reads)
}

// Compare every value and its multiplicity regardless of row order.
func requireOriginalBindingMultiset[T comparable](t *testing.T, name string, expected, actual []T) {
	t.Helper()
	counts := make(map[T]int, len(expected))
	for _, value := range expected {
		counts[value]++
	}
	for _, value := range actual {
		counts[value]--
	}
	var missing, unexpected int
	for _, count := range counts {
		missing += max(count, 0)
		unexpected += max(-count, 0)
	}
	require.True(t, missing == 0 && unexpected == 0, "%s: %d missing entries, %d unexpected entries", name, missing, unexpected)
}

func originalBindingAuditKeys(audits []bindingRejectionAudit) []string {
	keys := make([]string, 0, len(audits))
	for _, audit := range audits {
		var key strings.Builder
		key.WriteString(strconv.Quote(audit.Tenant))
		if audit.Payload != nil {
			// Quoted strings preserve all bytes and mark field boundaries.
			// A non-nil empty payload still contributes the opening brace.
			key.WriteByte('{')
			for _, field := range slices.Sorted(maps.Keys(audit.Payload)) {
				key.WriteString(strconv.Quote(field))
				key.WriteString(strconv.Quote(audit.Payload[field]))
			}
		}
		keys = append(keys, key.String())
	}
	return keys
}

func requireOriginalBindingAudits(t *testing.T, expected, actual []bindingRejectionAudit) {
	t.Helper()
	requireOriginalBindingMultiset(t, "containment rejection audits", originalBindingAuditKeys(expected), originalBindingAuditKeys(actual))
}

func checkOriginalClaimCapture(t *testing.T, payload []byte, binding domain.AccessBindingID, coords []originalBindingCoord, sources []originalBindingSource) {
	t.Helper()
	var capture struct {
		Binding     domain.AccessBindingID
		Converge    bool
		Coordinates []originalBindingCoord
		Sources     []originalBindingSource
	}
	require.NoError(t, json.Unmarshal(payload, &capture))
	require.Equal(t, binding, capture.Binding)
	require.False(t, capture.Converge)
	requireOriginalBindingMultiset(t, "binding coordinates", coords, capture.Coordinates)
	requireOriginalBindingMultiset(t, "binding sources", sources, capture.Sources)
}

func checkOriginalClaimEffects(t *testing.T, r protocolRig, binding domain.AccessBindingID, user domain.UserID, project, foreign string,
	rejected [][4]string, expectedAudits []bindingRejectionAudit, unchanged []bindingRejectionMember,
) {
	t.Helper()
	members, audits := bindingRejectionEffects(t, r, binding)
	keys := make([][4]string, 0, len(members))
	for _, member := range members {
		keys = append(keys, member.Key)
	}
	requireOriginalBindingMultiset(t, "rejected binding member keys", rejected, keys)
	requireOriginalBindingAudits(t, expectedAudits, audits)
	versions := make(map[[4]string]string, len(members))
	for _, member := range members {
		versions[member.Key] = member.Version
	}
	for _, member := range unchanged {
		require.Equal(t, member.Version, versions[member.Key], "unchanged rejection %v", member.Key)
	}
	own, outside := "project:"+project, "project:"+foreign
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+string(user), "admin", own))
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+string(user), "admin", outside))
	checkVerificationAccess(t, r, string(user), "admin", own, outside)
	var rejectedTuples int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*)
		FROM kaname.access_binding_emitted_tuples e JOIN kaname.access_binding_target_members m
			ON (m.binding_id,m.object_type,m.object_id)=(e.binding_id,e.member_object_type,e.member_object_id)
		WHERE e.binding_id=$1 AND m.verification_status='REJECTED'`, binding).Scan(&rejectedTuples))
	require.Zero(t, rejectedTuples)
}

func originalBindingInventory(t *testing.T, r protocolRig, binding domain.AccessBindingID, project, tenant string) (
	[]originalBindingCoord, []originalBindingSource, [][4]string, []bindingRejectionAudit,
) {
	t.Helper()
	const role = domain.ClusterAdminRoleID
	var rule string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT rule_fp FROM kaname.role_rule_selectors
    WHERE role_id=$1 AND live AND arm='anchor'`, role).Scan(&rule))
	// Read the raw IAM tables before either pass. Project ownership is taken
	// from each object's row, independently of the staged census and its commands.
	rows, err := r.admin.Query(r.ctx, `
    SELECT 'iam.account', id, '' FROM kaname.accounts
    UNION ALL SELECT 'iam.project', id, id FROM kaname.projects
    UNION ALL SELECT 'iam.user', id, '' FROM kaname.users
    UNION ALL SELECT 'iam.group', id, '' FROM kaname.groups
    UNION ALL SELECT 'iam.serviceAccount', id, '' FROM kaname.service_accounts
    UNION ALL SELECT 'iam.role', id, coalesce(project_id,'') FROM kaname.roles
    UNION ALL SELECT 'iam.accessBinding', id,
        CASE WHEN resource_type='project' THEN resource_id ELSE '' END FROM kaname.access_bindings`)
	require.NoError(t, err)
	defer rows.Close()

	// Kind numbers are part of the signed capture format. The SQL owner
	// independently rereads each source's contents, including empty sources.
	const projectRow, groupMembers, groupLedger, objectRow, memberships = 1, 21, 22, 30, 31
	var coords []originalBindingCoord
	var sources []originalBindingSource
	var rejected [][4]string
	var audits []bindingRejectionAudit
	addSource := func(kind int, typ, id string) {
		sources = append(sources, originalBindingSource{Kind: kind, originalBindingCoord: originalBindingCoord{Type: typ, ID: id}})
	}
	for _, kind := range []int{8, 9, 10, 11} { // binding, subjects, members, ledger
		addSource(kind, "binding", string(binding))
	}
	for _, kind := range []int{12, 13} { // role, selectors
		addSource(kind, "role", role)
	}
	for rows.Next() {
		var coord originalBindingCoord
		var parentProject string
		require.NoError(t, rows.Scan(&coord.Type, &coord.ID, &parentProject))
		coords = append(coords, coord)
		addSource(objectRow, coord.Type, coord.ID)
		switch coord.Type {
		case "iam.project":
			addSource(projectRow, "project", coord.ID)
		case "iam.user":
			addSource(memberships, coord.Type, coord.ID)
		case "iam.group":
			addSource(groupMembers, coord.Type, coord.ID)
			addSource(groupLedger, coord.Type, coord.ID)
		}
		if parentProject != project {
			rejected = append(rejected, [4]string{role, rule, coord.Type, coord.ID})
			audits = append(audits, bindingRejectionAudit{Tenant: tenant, Payload: map[string]string{
				"binding_id": string(binding), "object_type": coord.Type, "object_id": coord.ID,
				"scope_type": "project", "scope_id": project, "reason": "not contained in scope",
			}})
		}
	}
	require.NoError(t, rows.Err())
	return coords, sources, rejected, audits
}
