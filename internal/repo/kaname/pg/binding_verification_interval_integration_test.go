// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

const (
	verificationObserve      = "AS observed_before_admission"
	verificationEntry        = "SELECT kaname.authority_protocol_enter_typed_v"
	verificationSpool        = "CREATE TEMP TABLE kaname_binding_stage("
	verificationCapture      = "FROM kaname.authority_binding_stage_capture_scoped_delta_v1("
	projectionCaptureCall    = "FROM kaname.authority_binding_stage_capture_scoped_delta_v2("
	projectionRebaseCall     = "FROM kaname.authority_binding_stage_rebase_publication_v5("
	verificationRebase       = "FROM kaname.authority_binding_stage_rebase_publication_v2("
	creationRebaseCall       = "FROM kaname.authority_binding_stage_rebase_publication_v3("
	verificationLocalLock    = "FROM kaname.authority_binding_local_epoch_lock_v3("
	verificationLocalRecheck = "FROM kaname.authority_binding_local_epoch_lock_v1("
	verificationGlobalLock   = "SELECT kaname.authority_binding_epoch_lock("
	verificationFinalize     = "SELECT kaname.authority_binding_stage_sequence_finalize_v3("
)

func isVerificationCapture(statement string) bool {
	return strings.Contains(statement, verificationCapture) || strings.Contains(statement, projectionCaptureCall)
}

func isVerificationRebase(statement string) bool {
	return strings.Contains(statement, verificationRebase) || strings.Contains(statement, creationRebaseCall) ||
		strings.Contains(statement, inviteRebaseCall) || strings.Contains(statement, projectionRebaseCall)
}

type verificationStatement struct {
	sql    string
	args   []any
	resume chan struct{}
}

type verificationTraceKey struct{}

type verificationIntervalTrace struct {
	pauses                                                   []string
	next                                                     int
	at                                                       chan verificationStatement
	censuses, observations, rebases, localLocks, globalLocks int
	captures                                                 [][]byte
	localVectors                                             [][]byte
	rebaseVectors                                            [][]byte
	conflicts                                                []string
	finalTimes                                               []time.Time
	timeErr                                                  error
	readDecision                                             bool
	applies                                                  int
}

func (tr *verificationIntervalTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, verificationSpool):
		tr.censuses++
	case isVerificationCapture(q.SQL):
		tr.captures = append(tr.captures, q.Args[0].([]byte))
	case isVerificationRebase(q.SQL):
		tr.rebases++
		tr.rebaseVectors = append(tr.rebaseVectors, q.Args[2].([]byte))
	case strings.Contains(q.SQL, verificationLocalLock):
		tr.localLocks++
		tr.localVectors = append(tr.localVectors, q.Args[1].([]byte))
	case strings.Contains(q.SQL, verificationLocalRecheck):
		tr.localVectors = append(tr.localVectors, q.Args[1].([]byte))
	case strings.Contains(q.SQL, verificationGlobalLock):
		tr.globalLocks++
	// Count the statement attempting the receipt on both paths. The
	// account finalizer issues its UPDATE inside PostgreSQL, outside the
	// client tracer. verificationFinishClaim checks the committed effect.
	case strings.Contains(q.SQL, "SET applied_generation="), strings.Contains(q.SQL, emptyAccountFinalize):
		tr.applies++
	}
	if tr.next < len(tr.pauses) && strings.Contains(q.SQL, tr.pauses[tr.next]) {
		tr.next++
		resume := make(chan struct{})
		select {
		case tr.at <- verificationStatement{q.SQL, q.Args, resume}:
		case <-ctx.Done():
			return ctx
		}
		select {
		case <-resume:
		case <-ctx.Done():
		}
	}
	return context.WithValue(ctx, verificationTraceKey{}, q.SQL)
}

func (tr *verificationIntervalTrace) TraceQueryEnd(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryEndData) {
	statement, _ := ctx.Value(verificationTraceKey{}).(string)
	if q.Err == nil && strings.Contains(statement, verificationObserve) {
		tr.observations++
	}
	var pgErr *pgconn.PgError
	if errors.As(q.Err, &pgErr) && pgErr.Code == "40001" && pgErr.Message == "binding stage changed" {
		tr.conflicts = append(tr.conflicts, statement)
	}
	if tr.readDecision && strings.Contains(statement, verificationFinalize) && q.Err == nil {
		var at time.Time
		tr.timeErr = c.QueryRow(ctx,
			`SELECT public.binding_verification_test_decision_at()`).Scan(&at)
		tr.finalTimes = append(tr.finalTimes, at)
	}
}

type verificationSweep struct {
	*verificationIntervalTrace
	ctx  context.Context
	done chan struct{}
	err  error
}

func startVerificationSweep(t *testing.T, r protocolRig, claim seed.BindingClaim, readDecision bool, pauses ...string) *verificationSweep {
	t.Helper()
	if readDecision {
		// Only this disposable fixture exposes the attested decision timestamp.
		// The actual protocol attestation and its visibility remain private.
		_, err := r.admin.Exec(r.ctx, `CREATE FUNCTION public.binding_verification_test_decision_at() RETURNS timestamptz
			LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
				SELECT (kaname.authority_protocol_attestation()->>'decision_at')::timestamptz
			$$;
			REVOKE ALL ON FUNCTION public.binding_verification_test_decision_at() FROM PUBLIC;
			GRANT EXECUTE ON FUNCTION public.binding_verification_test_decision_at() TO `+pgx.Identifier{r.role}.Sanitize())
		require.NoError(t, err)
	}
	trace := &verificationIntervalTrace{pauses: pauses, at: make(chan verificationStatement), readDecision: readDecision}
	engine := bindingStageEngine(t, r, trace)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	sweep := &verificationSweep{verificationIntervalTrace: trace, ctx: ctx, done: make(chan struct{})}
	go func() {
		defer close(sweep.done)
		sweep.err = engine.SweepBinding(ctx, claim.ID)
	}()
	t.Cleanup(func() {
		cancel()
		<-sweep.done
	})
	return sweep
}

func (s *verificationSweep) pause(t *testing.T) verificationStatement {
	t.Helper()
	select {
	case q := <-s.at:
		return q
	case <-s.done:
		t.Fatalf("sweep finished before barrier %d: %v", s.next+1, s.err)
	case <-s.ctx.Done():
		t.Fatal(s.ctx.Err())
	}
	return verificationStatement{}
}

func (s *verificationSweep) finish(t *testing.T, censuses, applies int, conflict string) {
	t.Helper()
	select {
	case <-s.done:
		require.NoError(t, s.timeErr)
		require.NoError(t, s.err)
	case <-s.ctx.Done():
		t.Fatal(s.ctx.Err())
	}
	require.Equal(t, censuses, s.censuses)
	require.Equal(t, applies, s.applies)
	if conflict == "" {
		require.Empty(t, s.conflicts)
		return
	}
	require.Len(t, s.conflicts, 1)
	require.Contains(t, s.conflicts[0], conflict)
}

func verificationAssertUnapplied(t *testing.T, r protocolRig, claim seed.BindingClaim) bool {
	t.Helper()
	var applied, clean bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT applied_generation IS NOT DISTINCT FROM $2,
		(completed<$2 AND lease_token=$3::uuid
		AND NOT EXISTS (SELECT FROM kaname.binding_reconcile_completion c WHERE c.binding_id=$1 AND c.generation=$2)) IS TRUE
		FROM kaname.binding_reconcile_work WHERE binding_id=$1`, claim.ID, claim.Generation, claim.Token).Scan(&applied, &clean))
	require.False(t, applied, "an obsolete snapshot cannot record application")
	require.True(t, clean, "an obsolete snapshot cannot record ACK or change the current token")
	return applied
}

type verificationClaimResult struct {
	applications int
	receipt, ack bool
	worker       string
}

func verificationFinishClaim(t *testing.T, r protocolRig, queue *kanamepg.BindingWorkQueue, claim seed.BindingClaim) verificationClaimResult {
	t.Helper()
	var result verificationClaimResult
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.binding_reconcile_work
		WHERE binding_id=$1 AND applied_generation=$2 AND applied_result='converged'`, claim.ID, claim.Generation).Scan(&result.applications))
	require.Equal(t, 1, result.applications)
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
	result.ack = ack
	duplicate, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.False(t, duplicate)
	var completions int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),coalesce(min(worker),'') FROM ONLY kaname.binding_reconcile_completion
		WHERE binding_id=$1 AND generation=$2 AND outcome='converged'`, claim.ID, claim.Generation).Scan(&completions, &result.worker))
	require.Equal(t, 1, completions)
	require.NotEmpty(t, result.worker)
	result.receipt = completions == 1
	return result
}

func verificationRegister(t *testing.T, f bindingLocalEpochFixture, suffix string) string {
	t.Helper()
	registrar, _, _ := admissionRegistrar(t, f.r, regStore{inner: f.store})
	out, err := registrar.Execute(f.r.ctx, registration.Input{
		Email: "verification-interval-" + suffix + "@example.invalid", Password: "correct-horse-battery-staple-9",
	})
	require.NoError(t, err)
	require.False(t, out.Invited)
	require.False(t, out.View.EmailVerified)
	var project string
	require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT id FROM kaname.projects WHERE account_id=$1 AND name='default'`,
		out.View.User.AccountID).Scan(&project))
	return project
}

func verificationCommitMixedPrefix(t *testing.T, f bindingLocalEpochFixture, publisher domain.AccessBindingID, scope string, confirm func()) string {
	t.Helper()
	const scopeRevision = `SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=$1`
	var before, after int64
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, scopeRevision, scope).Scan(&before))
	require.NoError(t, bindingStageEngine(t, f.r, nil).SweepBinding(f.r.ctx, publisher))
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, scopeRevision, scope).Scan(&after))
	require.Greater(t, after, before)
	var publicationRows int
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_publication_delta
		WHERE scope=$1 AND binding_id=$2 AND revision>$3 AND revision<=$4`, scope, publisher, before, after).Scan(&publicationRows))
	require.EqualValues(t, after-before, publicationRows)
	published, _ := f.revisions(t)

	project := verificationRegister(t, f, "prefix")
	registered, ordinary := f.revisions(t)
	require.Greater(t, registered, published)
	var registrationRows int
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_registration_delta
		WHERE previous_revision=$1 AND revision=$2 AND NOT (to_jsonb(binding_registration_delta) ? 'event_xid')`,
		published, registered).Scan(&registrationRows))
	require.Equal(t, 1, registrationRows, "registration uses the existing sealed interval format")

	confirm()
	verified, currentOrdinary := f.revisions(t)
	require.Equal(t, registered+1, verified)
	require.Equal(t, ordinary+1, currentOrdinary)
	require.Equal(t, 1, verificationWitnessCount(t, f.r, registered, verified))
	t.Logf("mixed prefix publications=%d sealed registrations=%d confirmations=1", publicationRows, registrationRows)
	return project
}

func verificationWitnessCount(t *testing.T, r protocolRig, after, through int64) int {
	t.Helper()
	var n int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta
		WHERE revision>$1 AND revision<=$2`, after, through).Scan(&n))
	return n
}

func TestBindingVerificationMixedProjectInterval(t *testing.T) {
	var target, publisher bindingPublicationTarget
	f := newBindingLocalEpochFixture(t, false, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "vmt", "project")
		publisher = seedBindingPublicationTarget(t, r, r.b, "vmp", "project")
	})
	f.id = target.binding
	peer := verificationPeer(t, f, 100)
	queue, claim := claimVerificationTarget(t, f.r, f.id)
	sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry)
	p := sweep.pause(t)
	require.Equal(t, "global", p.args[0])
	project := verificationCommitMixedPrefix(t, f, publisher.binding, f.r.b, func() { confirmVerificationPeer(t, f, peer) })
	close(p.resume)
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	require.Equal(t, 2, sweep.globalLocks)
	require.Zero(t, sweep.localLocks)

	var requested, applied int64
	require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT requested,applied_generation
		FROM kaname.binding_reconcile_work WHERE binding_id=$1`, target.binding).Scan(&requested, &applied))
	require.Equal(t, claim.Generation, applied)
	require.Equal(t, claim.Generation+1, requested, "the new candidate remains an obligation")
	checkProject := func(wantRejected int) {
		t.Helper()
		require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, target.binding, "user:"+target.user, "v_get", "project:"+string(target.project)))
		require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, target.binding, "user:"+target.user, "v_get", "project:"+project))
		var rejected, audited int
		require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT
			(SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_type='iam.project'
				AND object_id=$2 AND verification_status='REJECTED'),
			(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.access_binding.containment_rejected'
				AND event_payload->>'binding_id'=$1 AND event_payload->>'object_type'='iam.project'
				AND event_payload->>'object_id'=$2)`, target.binding, project).Scan(&rejected, &audited))
		require.Equal(t, wantRejected, rejected)
		require.Equal(t, wantRejected, audited)
	}
	checkProject(0)
	verificationFinishClaim(t, f.r, queue, claim)
	follow, err := claimDeltaTarget(t, f.r, queue, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, follow.ID)
	require.Equal(t, requested, follow.Generation)
	require.NoError(t, bindingStageEngine(t, f.r, nil).SweepBinding(seed.WithBindingClaim(f.r.ctx, follow), follow.ID))
	verificationFinishClaim(t, f.r, queue, follow)
	checkProject(1)
}

func TestBindingVerificationLateIntervalAtEpochLock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change string
	}{
		{"local independent confirmation before admission", "independent"},
		{"local dependent confirmation before admission", "dependent"},
		{"local independent registration after signed rebase", "registration"},
		{"local unknown change after signed rebase", "unknown"},
		{"global unknown change after signed rebase", "global"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var publisher, project bindingPublicationTarget
			var dependent, publicationScope string
			f := newBindingLocalEpochFixture(t, false, func(r protocolRig) {
				publicationScope = r.a
				if tc.change == "global" {
					publicationScope = r.b
					project = seedBindingPublicationTarget(t, r, r.a, "vlg", "project")
				}
				publisher = seedBindingPublicationTarget(t, r, publicationScope, "vlp", "project")
				dependent = seedMemberUser(t, r.ctx, r.admin, r.a, "verification-late-dependent")
			})
			firstRead, finalLock, mode := verificationObserve, verificationLocalLock, "accounts"
			if tc.change == "global" {
				f.id = project.binding
				firstRead, finalLock, mode = verificationEntry, verificationGlobalLock, "global"
			}
			beforeAdmission := tc.change == "independent" || tc.change == "dependent"
			lateBarrier := finalLock
			if beforeAdmission {
				lateBarrier = verificationEntry
			}
			wantConflict := ""
			switch tc.change {
			case "dependent":
				wantConflict = verificationRebase
			case "unknown", "global":
				wantConflict = finalLock
			}
			first := verificationPeer(t, f, 101)
			var late humansession.ConfirmVerificationInput
			switch tc.change {
			case "independent":
				late = verificationPeer(t, f, 102)
			case "dependent":
				late = verificationExistingMember(t, f, domain.UserID(dependent))
			}
			queue, claim := claimVerificationTarget(t, f.r, f.id)
			pauses := []string{firstRead, lateBarrier}
			if wantConflict != "" {
				pauses = append(pauses, verificationEntry)
			}
			sweep := startVerificationSweep(t, f.r, claim, wantConflict == "", pauses...)
			firstReadCall := sweep.pause(t)
			var accounts []string
			if tc.change == "global" {
				require.Equal(t, mode, firstReadCall.args[0])
			} else {
				accounts = firstReadCall.args[0].([]string)
				require.Equal(t, []string{f.r.a}, accounts)
			}
			var original []byte
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT kaname.authority_binding_epoch_read($1::text[])`, accounts).Scan(&original))
			candidate := verificationCommitMixedPrefix(t, f, publisher.binding, publicationScope, func() { confirmVerificationPeer(t, f, first) })
			var before []byte
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT kaname.authority_binding_epoch_read($1::text[])`, accounts).Scan(&before))
			close(firstReadCall.resume)

			write := sweep.pause(t)
			if tc.change != "global" {
				require.Equal(t, 1, sweep.observations, "the first local read succeeded before admission")
			}
			var prefixAtBarrier []byte
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT kaname.authority_binding_epoch_read($1::text[])`, accounts).Scan(&prefixAtBarrier))
			require.JSONEq(t, string(before), string(prefixAtBarrier))
			require.NotEqual(t, string(original), string(prefixAtBarrier), "the first read crosses the mixed prefix")
			if beforeAdmission {
				require.Equal(t, mode, write.args[0])
				require.Zero(t, sweep.rebases)
				require.Zero(t, sweep.localLocks)
			} else {
				require.Equal(t, 1, sweep.rebases, "signed rebase accepted the entire mixed prefix before this barrier")
				require.JSONEq(t, string(before), string(write.args[1].([]byte)))
			}
			shared, ordinary := f.revisions(t)
			switch tc.change {
			case "independent", "dependent":
				confirmVerificationPeer(t, f, late)
			case "registration":
				verificationRegister(t, f, "late")
			default:
				verificationUnknownBump(t, f.r, f.r.admin)
			}
			nowShared, nowOrdinary := f.revisions(t)
			wantWitness := 1
			switch tc.change {
			case "registration":
				require.Greater(t, nowShared, shared)
				require.Equal(t, ordinary, nowOrdinary)
				wantWitness = 0
				var sealed int
				require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_registration_delta
					WHERE previous_revision=$1 AND revision=$2`, shared, nowShared).Scan(&sealed))
				require.Equal(t, 1, sealed)
			default:
				require.Equal(t, shared+1, nowShared)
				require.Equal(t, ordinary+1, nowOrdinary)
				if tc.change == "unknown" || tc.change == "global" {
					wantWitness = 0
				}
			}
			require.Equal(t, wantWitness, verificationWitnessCount(t, f.r, shared, nowShared))
			var after []byte
			var committedAt time.Time
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT kaname.authority_binding_epoch_read($1::text[]),clock_timestamp()`, accounts).Scan(&after, &committedAt))
			require.NotEqual(t, string(before), string(after))
			verificationAssertUnapplied(t, f.r, claim)
			close(write.resume)

			if wantConflict == "" {
				sweep.finish(t, 1, 1, "")
				require.Equal(t, 1, sweep.rebases)
				require.Equal(t, 1, sweep.localLocks)
				require.Zero(t, sweep.globalLocks)
				require.Len(t, sweep.localVectors, 2)
				initialGuard := before
				if beforeAdmission {
					initialGuard = after
				}
				require.JSONEq(t, string(initialGuard), string(sweep.localVectors[0]))
				require.JSONEq(t, string(after), string(sweep.localVectors[1]), "final protected check receives the entire current vector")
				require.Len(t, sweep.finalTimes, 1)
				require.False(t, sweep.finalTimes[0].Before(committedAt), "the final decision clock follows the late commit")
			} else {
				retry := sweep.pause(t)
				verificationAssertUnapplied(t, f.r, claim)
				if tc.change == "global" {
					var requested int64
					require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT requested FROM kaname.binding_reconcile_work
						WHERE binding_id=$1`, claim.ID).Scan(&requested))
					require.Equal(t, claim.Generation, requested, "the strict conflict must roll back the proposed follow-on")
				} else {
					require.Zero(t, stageCount(t, f.r, claim.ID))
				}
				close(retry.resume)
				sweep.finish(t, 2, 1, wantConflict)
			}
			require.NotEmpty(t, sweep.rebaseVectors)
			require.JSONEq(t, string(original), string(sweep.rebaseVectors[0]), "the first signed rebase starts at the original RR vector")
			verificationFinishClaim(t, f.r, queue, claim)
			if tc.change == "global" {
				require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, project.binding, "user:"+project.user, "v_get", "project:"+string(project.project)))
				require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, project.binding, "user:"+project.user, "v_get", "project:"+string(publisher.project)))
				require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, project.binding, "user:"+project.user, "v_get", "project:"+candidate))
				var rejected int
				require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT count(*) FROM kaname.access_binding_target_members
					WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2 AND verification_status='REJECTED'`,
					claim.ID, candidate).Scan(&rejected))
				require.Equal(t, 1, rejected, "the fresh census handles the candidate itself")
			} else {
				f.checkGroup(t, f.own, true)
				f.checkGroup(t, f.foreign, false)
			}
		})
	}
}

// Issue a session and verification letter for an existing active member of the
// same account as the binding. Confirmation uses the ordinary public use case.
func verificationExistingMember(t *testing.T, f bindingLocalEpochFixture, id domain.UserID) humansession.ConfirmVerificationInput {
	t.Helper()
	sessions := kanamepg.NewHumanSessionRepo(f.r.runtime)
	bearer := hsIssue(t, sessions, hsSession(id, "verification-dependent", time.Now().UTC()))
	request, err := humansession.NewRequestVerificationUseCase(humansession.VerificationDeps{
		RequirePreparedWrite: true,
		Store:                admissionVerificationStore{sessions: sessions, inner: f.store},
		Pace:                 admissionPace(),
	})
	require.NoError(t, err)
	_, err = request.Execute(f.r.ctx, bearer)
	require.NoError(t, err)
	return humansession.ConfirmVerificationInput{Bearer: bearer, Code: admissionLetter(t, f.r, id, "mail.verification.send")}
}

type verificationExecer interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func verificationOwnerConfirm(t *testing.T, r protocolRig, db verificationExecer, user string) {
	t.Helper()
	tag, err := db.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp()
		WHERE id=$1 AND invite_status='ACTIVE' AND email_verified_at IS NULL`, user)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func verificationUnknownBump(t *testing.T, r protocolRig, db verificationExecer) {
	t.Helper()
	tag, err := db.Exec(r.ctx, `UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=''`)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func TestBindingVerificationRefusesUnprovenInterval(t *testing.T) {
	f := newVerificationOwnerFixture(t)
	control := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.b, "verification-history-control")
	queue, claim := claimVerificationTarget(t, f.r, f.id)
	sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry)
	entry := sweep.pause(t)
	before, _ := f.revisions(t)
	verificationOwnerConfirm(t, f.r, f.r.admin, control)
	after, _ := f.revisions(t)
	require.Equal(t, before+1, after)
	require.Equal(t, 1, verificationWitnessCount(t, f.r, before, after))
	close(entry.resume)
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	verificationFinishClaim(t, f.r, queue, claim)

	for _, name := range []string{"missing", "evicted ring slot", "repeated event", "rewritten row version", "transaction predates snapshot", "wrong generation", "same transaction gap"} {
		t.Run(name, func(t *testing.T) {
			f := f
			f.r = bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(f.r.ctx))
			group := stageSeedGroups(t, f.r, f.r.a, 1, "verify-"+strings.ReplaceAll(name, " ", "-"))[0]
			user := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.b, "verification-history-"+strings.ReplaceAll(name, " ", "-"))
			if name == "transaction predates snapshot" {
				// This witness has a matching xmin but asserts a future revision
				// from a transaction already visible in the RR census.
				tag, err := f.r.admin.Exec(f.r.ctx, `INSERT INTO kaname_reconcile.binding_verification_delta
					(slot,generation,revision,event_xid,user_id,account_id)
					SELECT mod(revision+1,4096)::integer,generation,revision+1,pg_current_xact_id(),$1,$2
					FROM ONLY kaname.authority_binding_epoch WHERE scope=''`, user, f.r.b)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			queue, claim := claimVerificationTarget(t, f.r, f.id)
			sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry, verificationEntry)
			first := sweep.pause(t)
			shared, ordinary := f.revisions(t)
			tx, err := f.r.admin.Begin(f.r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			if name == "transaction predates snapshot" {
				verificationUnknownBump(t, f.r, tx)
			} else {
				verificationOwnerConfirm(t, f.r, tx, user)
				var valid int
				require.NoError(t, tx.QueryRow(f.r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta
					WHERE revision=$1 AND user_id=$2 AND account_id=$3 AND event_xid=pg_current_xact_id()
					AND xmin=mod(event_xid::text::numeric,4294967296)::text::xid`,
					shared+1, user, f.r.b).Scan(&valid))
				require.Equal(t, 1, valid, "every journal fault starts with a genuine witness")
			}

			bumps, witnesses := int64(1), 1
			var statement string
			switch name {
			case "missing":
				statement = `DELETE FROM ONLY kaname_reconcile.binding_verification_delta WHERE revision=$1`
				witnesses = 0
			case "evicted ring slot":
				// Model retention of a later revision in the same bounded slot.
				statement = `UPDATE ONLY kaname_reconcile.binding_verification_delta SET revision=revision+4096 WHERE revision=$1`
				witnesses = 0
			case "repeated event":
				verificationUnknownBump(t, f.r, tx)
				bumps, witnesses = 2, 2
				statement = `INSERT INTO kaname_reconcile.binding_verification_delta(slot,generation,revision,event_xid,user_id,account_id)
					SELECT mod(revision+1,4096)::integer,generation,revision+1,event_xid,user_id,account_id
					FROM ONLY kaname_reconcile.binding_verification_delta WHERE revision=$1`
			case "wrong generation":
				statement = `UPDATE ONLY kaname_reconcile.binding_verification_delta SET generation='foreign-generation' WHERE revision=$1`
			case "same transaction gap":
				verificationUnknownBump(t, f.r, tx)
				bumps = 2
				var sameXID bool
				require.NoError(t, tx.QueryRow(f.r.ctx, `SELECT d.event_xid=pg_current_xact_id()
					AND e.xmin=d.xmin AND e.revision=d.revision+1 FROM ONLY kaname_reconcile.binding_verification_delta d
					CROSS JOIN ONLY kaname.authority_binding_epoch e WHERE e.scope='' AND d.revision=$1`, shared+1).Scan(&sameXID))
				require.True(t, sameXID, "one transaction contains one attested and one unattested increase")
			}
			if statement != "" {
				tag, err := tx.Exec(f.r.ctx, statement, shared+1)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			require.NoError(t, tx.Commit(f.r.ctx))
			if name == "rewritten row version" {
				tag, err := f.r.admin.Exec(f.r.ctx, `UPDATE ONLY kaname_reconcile.binding_verification_delta
					SET generation=generation WHERE revision=$1 AND xmin=mod(event_xid::text::numeric,4294967296)::text::xid`, shared+1)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			nowShared, nowOrdinary := f.revisions(t)
			require.Equal(t, shared+bumps, nowShared)
			require.Equal(t, ordinary+bumps, nowOrdinary)
			require.Equal(t, witnesses, verificationWitnessCount(t, f.r, shared, nowShared))
			switch name {
			case "evicted ring slot":
				var occupant int64
				require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT revision FROM ONLY kaname_reconcile.binding_verification_delta
					WHERE slot=mod($1::bigint,4096)::integer`, shared+1).Scan(&occupant))
				require.Equal(t, shared+1+4096, occupant)
			case "rewritten row version":
				var mismatch bool
				require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT xmin<>mod(event_xid::text::numeric,4294967296)::text::xid
					FROM ONLY kaname_reconcile.binding_verification_delta WHERE revision=$1`, shared+1).Scan(&mismatch))
				require.True(t, mismatch)
			case "transaction predates snapshot":
				var older bool
				require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid AND d.xmin<>e.xmin
					FROM ONLY kaname_reconcile.binding_verification_delta d CROSS JOIN ONLY kaname.authority_binding_epoch e
					WHERE e.scope='' AND d.revision=$1`, shared+1).Scan(&older))
				require.True(t, older)
			}
			close(first.resume)
			retry := sweep.pause(t)
			verificationAssertUnapplied(t, f.r, claim)
			var subject string
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, f.id).Scan(&subject))
			require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+group))
			close(retry.resume)
			sweep.finish(t, 2, 1, verificationRebase)
			verificationFinishClaim(t, f.r, queue, claim)
			require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+group))
			f.checkGroup(t, f.own, true)
			f.checkGroup(t, f.foreign, false)
			t.Logf("shared increases=%d ordinary increases=%d witnesses in interval=%d", bumps, bumps, witnesses)
		})
	}
}

func claimVerificationTarget(t *testing.T, r protocolRig, id domain.AccessBindingID) (*kanamepg.BindingWorkQueue, seed.BindingClaim) {
	t.Helper()
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "binding-verification-interval")
	var previous int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT coalesce((SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1),0)`, id).Scan(&previous))
	require.NoError(t, queue.RequestBinding(r.ctx, id, previous+1))
	claim, err := claimDeltaTarget(t, r, queue, id, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, claim.ID)
	return queue, claim
}

// The owner fixture retains compatibility mode for deliberate raw journal
// controls. The staged sweep itself still uses a signed runtime LOGIN.
func newVerificationOwnerFixture(t *testing.T) bindingLocalEpochFixture {
	t.Helper()
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	f := bindingLocalEpochFixture{sevenCRUDPublicWorld: sevenCRUDPublicWorld{r: r, ctx: r.ctx}}
	f.own = stageSeedGroups(t, r, r.a, 1, "verification-own")[0]
	f.foreign = stageSeedGroups(t, r, r.b, 1, "verification-foreign")[0]
	f.id = stageBinding(t, r, r.a, false)
	return f
}

func TestBindingVerificationLockedSuffix(t *testing.T) {
	for _, variant := range []string{"independent", "dependent", "lease lost"} {
		t.Run(variant, func(t *testing.T) {
			var publisher bindingPublicationTarget
			var user, account string
			f := newBindingLocalEpochFixture(t, false, func(r protocolRig) {
				publisher = seedBindingPublicationTarget(t, r, r.a, "vls", "project")
				account = r.b
				if variant == "dependent" {
					account = r.a
				}
				user = seedMemberUser(t, r.ctx, r.admin, account, "verification-locked-suffix")
			})
			peer := verificationPeer(t, f, 103)
			queue, claim := claimVerificationTarget(t, f.r, f.id)
			pauses := []string{verificationObserve, verificationLocalLock}
			if variant == "dependent" {
				pauses = append(pauses, verificationEntry)
			}
			sweep := startVerificationSweep(t, f.r, claim, variant == "independent", pauses...)
			observe := sweep.pause(t)
			accounts := observe.args[0].([]string)
			require.Equal(t, []string{f.r.a}, accounts)
			verificationCommitMixedPrefix(t, f, publisher.binding, f.r.a, func() { confirmVerificationPeer(t, f, peer) })
			var prefix []byte
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT kaname.authority_binding_epoch_read($1::text[])`, accounts).Scan(&prefix))
			close(observe.resume)

			lock := sweep.pause(t)
			require.Equal(t, 1, sweep.observations)
			require.Equal(t, 1, sweep.rebases)
			require.JSONEq(t, string(prefix), string(lock.args[1].([]byte)), "signed v2 finished before the late owner transaction")
			shared, ordinary := f.revisions(t)
			verificationOwnerSuffix(t, f.r, user, account, shared+1)
			next, nextOrdinary := f.revisions(t)
			require.Equal(t, shared+1, next)
			require.Equal(t, ordinary+1, nextOrdinary)
			require.Equal(t, 1, verificationWitnessCount(t, f.r, shared, next))
			var current []byte
			var committedAt time.Time
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT kaname.authority_binding_epoch_read($1::text[]),clock_timestamp()`,
				accounts).Scan(&current, &committedAt))
			verificationAssertUnapplied(t, f.r, claim)
			if variant == "lease lost" {
				tag, err := f.r.admin.Exec(f.r.ctx, `UPDATE kaname.binding_reconcile_work
					SET lease_until=clock_timestamp()-interval '1 second'
					WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$3`, f.id, claim.Token, claim.Generation)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			close(lock.resume)

			switch variant {
			case "independent":
				sweep.finish(t, 1, 1, "")
				require.Equal(t, 1, sweep.rebases)
				require.Len(t, sweep.localVectors, 2)
				require.JSONEq(t, string(current), string(sweep.localVectors[1]))
				require.Len(t, sweep.finalTimes, 1)
				require.False(t, sweep.finalTimes[0].Before(committedAt))
				verificationFinishClaim(t, f.r, queue, claim)
			case "dependent":
				retry := sweep.pause(t)
				verificationAssertUnapplied(t, f.r, claim)
				require.Zero(t, stageCount(t, f.r, claim.ID))
				close(retry.resume)
				sweep.finish(t, 2, 1, verificationLocalLock)
				verificationFinishClaim(t, f.r, queue, claim)
			case "lease lost":
				select {
				case <-sweep.done:
					require.ErrorIs(t, sweep.err, seed.ErrBindingClaimLost)
				case <-sweep.ctx.Done():
					t.Fatal(sweep.ctx.Err())
				}
				require.Equal(t, 1, sweep.censuses)
				require.Zero(t, sweep.applies)
				verificationAssertUnapplied(t, f.r, claim)
				ack, err := queue.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.False(t, ack)
				replacement, err := claimDeltaTarget(t, f.r, queue, f.id, time.Minute)
				require.NoError(t, err)
				require.Equal(t, claim.ID, replacement.ID)
				require.Equal(t, claim.Generation, replacement.Generation)
				require.NotEqual(t, claim.Token, replacement.Token)
				require.NoError(t, bindingStageEngine(t, f.r, nil).SweepBinding(seed.WithBindingClaim(f.r.ctx, replacement), f.id))
				verificationFinishClaim(t, f.r, queue, replacement)
			}
			f.checkGroup(t, f.own, true)
			f.checkGroup(t, f.foreign, false)
		})
	}
}

// The compatibility latch excludes a second API confirmation while a signed
// binding transaction is open. This disposable PostgreSQL fixture exercises
// the later SQL interval with a physical UPDATE and its real transition rows.
// Both epoch triggers fire. Their catalog state is restored before COMMIT.
func verificationOwnerSuffix(t *testing.T, r protocolRig, user, account string, revision int64) {
	t.Helper()
	const states = `SELECT
		(SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='kaname.users'::regclass AND tgname='binding_epoch_update'),
		(SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='kaname.authority_binding_epoch'::regclass AND tgname='binding_ordinary_root_update'),
		current_setting('session_replication_role')`
	checkStates := func(db bindingVerificationReader, update, role string) {
		t.Helper()
		var userTrigger, rootTrigger, replicationRole string
		require.NoError(t, db.QueryRow(r.ctx, states).Scan(&userTrigger, &rootTrigger, &replicationRole))
		require.Equal(t, update, userTrigger)
		require.Equal(t, "A", rootTrigger)
		require.Equal(t, role, replicationRole)
	}
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	checkStates(tx, "O", "origin")
	for _, query := range []string{
		`SET LOCAL lock_timeout='2s'`,
		`ALTER TABLE ONLY kaname.users ENABLE ALWAYS TRIGGER binding_epoch_update`,
		`SET LOCAL session_replication_role=replica`,
	} {
		_, err = tx.Exec(r.ctx, query)
		require.NoError(t, err)
	}
	checkStates(tx, "A", "replica")
	verificationOwnerConfirm(t, r, tx, user)
	var exact int
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta d
		JOIN ONLY kaname.users u ON u.id=d.user_id AND u.account_id=d.account_id
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope='' AND e.revision=d.revision AND e.generation=d.generation
		WHERE d.revision=$1 AND d.user_id=$2 AND d.account_id=$3 AND d.event_xid=pg_current_xact_id()
		AND d.xmin=u.xmin AND d.xmin=e.xmin AND isfinite(u.email_verified_at)`, revision, user, account).Scan(&exact))
	require.Equal(t, 1, exact)
	for _, query := range []string{
		`SET LOCAL session_replication_role=origin`,
		`ALTER TABLE ONLY kaname.users ENABLE TRIGGER binding_epoch_update`,
	} {
		_, err = tx.Exec(r.ctx, query)
		require.NoError(t, err)
	}
	checkStates(tx, "O", "origin")
	require.NoError(t, tx.Commit(r.ctx))
	checkStates(r.admin, "O", "origin")
}
