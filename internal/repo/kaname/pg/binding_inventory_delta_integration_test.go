// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

type bindingRegistrationDeltaTrace struct {
	*stageQueryBarrier
	censuses       atomic.Int32
	prepares       atomic.Int32
	rebases        atomic.Int32
	refusedRebases atomic.Int32
	rejectionABI   atomic.Int32
	t              *testing.T
}

type bindingDeltaTraceStatement struct{}

// A registration also submits one independent owner binding. Hold just those
// rows during selection, as another consumer would, so publishing them cannot
// change the epochs under test. The transaction never modifies or ACKs them.
func claimDeltaTarget(t *testing.T, r protocolRig, queue *kanamepg.BindingWorkQueue,
	id domain.AccessBindingID, lease time.Duration) (seed.BindingClaim, error) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(r.ctx) }()
	_, err = tx.Exec(r.ctx, `SELECT w.binding_id FROM kaname.binding_reconcile_work w
        JOIN kaname.access_bindings b ON b.id=w.binding_id
        JOIN kaname.accounts a ON a.id=b.resource_id AND a.owner_user_id=b.subject_id
        WHERE w.binding_id<>$1 AND b.resource_type='account' AND b.role_id=$2
          AND w.requested=1 AND w.completed=0 AND w.lease_token IS NULL
        ORDER BY w.binding_id FOR UPDATE OF w`, id, domain.OwnerRoleID)
	require.NoError(t, err)
	return queue.ClaimBinding(r.ctx, lease)
}

func (c *bindingRegistrationDeltaTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_apply_rejections_v1(") {
		c.rejectionABI.Store(1)
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_apply_rejections_v2(") {
		c.rejectionABI.Store(2)
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_capture_delta_v1(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_capture_scoped_delta_v1(") {
		c.censuses.Add(1)
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_rebase_delta_v1(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_rebase_publication_v1(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_rebase_publication_v2(") {
		c.rebases.Add(1)
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_sequence_prepare_v3(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_local_sequence_prepare_v1(") {
		c.prepares.Add(1)
	}
	if strings.Contains(q.SQL, "authority_binding_stage_") || strings.Contains(q.SQL, "authority_binding_epoch_") ||
		strings.Contains(q.SQL, "authority_binding_local_") || q.SQL == "commit" {
		ctx = context.WithValue(ctx, bindingDeltaTraceStatement{}, q.SQL)
	}
	return c.stageQueryBarrier.TraceQueryStart(ctx, conn, q)
}

func (c *bindingRegistrationDeltaTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	statement, _ := ctx.Value(bindingDeltaTraceStatement{}).(string)
	var err *pgconn.PgError
	if statement != "" && errors.As(q.Err, &err) {
		if err.Code == "40001" && (strings.Contains(statement, "FROM kaname.authority_binding_stage_rebase_delta_v1(") ||
			strings.Contains(statement, "FROM kaname.authority_binding_stage_rebase_publication_v1(") ||
			strings.Contains(statement, "FROM kaname.authority_binding_stage_rebase_publication_v2(")) {
			c.refusedRebases.Add(1)
		}
		c.t.Logf("%s: %s (%s), %s", statement, err.Message, err.Code, err.Where)
	}
}

// Hold a complete RR census between its commit and the signed RC entry.
func pauseBindingDeltaSweep(t *testing.T, r protocolRig, claim seed.BindingClaim) (*bindingRegistrationDeltaTrace, func()) {
	t.Helper()
	trace := &bindingRegistrationDeltaTrace{t: t, stageQueryBarrier: stageBarrier(t, "SELECT kaname.authority_protocol_enter_typed_v")}
	engine := bindingStageEngine(t, r, trace)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		result = engine.SweepBinding(ctx, claim.ID)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case <-trace.reached:
	case <-done:
		t.Fatalf("binding sweep ended before signed entry: %v", result)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	return trace, func() {
		t.Helper()
		close(trace.release)
		select {
		case <-done:
			require.NoError(t, result)
		case <-r.ctx.Done():
			t.Fatal(r.ctx.Err())
		}
	}
}

func TestBindingRegistrationDeltaLeavesFreshCensusForNextGeneration(t *testing.T) {
	world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.r.ctx))
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	register := func(t *testing.T, email string) (domain.AccessBindingID, string, domain.UserID) {
		t.Helper()
		out, err := registrar.Execute(r.ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		require.NoError(t, store.err)
		require.NoError(t, err)
		require.False(t, out.Invited)
		var id domain.AccessBindingID
		var project string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id,resource_id FROM kaname.access_bindings
    WHERE subject_id=$1 AND role_id=$2 AND resource_type='project' AND status='ACTIVE'`,
			out.View.User.ID, domain.ClusterAdminRoleID).Scan(&id, &project))
		return id, project, out.View.User.ID
	}
	id, ownProject, user := register(t, "delta-owner@example.invalid")
	_, err := r.runtime.Exec(r.ctx, `SELECT 1 FROM kaname_reconcile.binding_registration_delta LIMIT 0`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_binding_stage_rebase_delta_v1($1,'{}'::jsonb,1,gen_random_uuid(),16,16)`, id)
	requireAccessDefinitionSQLState(t, err, "42501")
	// Populate the original scope first. An otherwise empty queued sweep must
	// still check for new registrations ahead of its RC commit.
	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.SweepBinding(r.ctx, id))
	var startRevision int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&startRevision))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "registration-delta")
	require.NoError(t, queue.RequestBinding(r.ctx, id, 1))
	claim, err := claimDeltaTarget(t, r, queue, id, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, claim.ID)

	trace, resume := pauseBindingDeltaSweep(t, r, claim)
	var projects []string
	for i := range 4 {
		_, project, _ := register(t, fmt.Sprintf("delta-foreign-%d@example.invalid", i))
		projects = append(projects, project)
	}
	var intervals int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname_reconcile.binding_registration_delta WHERE previous_revision >= $1`, startRevision).Scan(&intervals))
	require.Equal(t, 4, intervals)
	resume()
	require.EqualValues(t, 1, trace.censuses.Load(), "the four registrations do not discard the completed census")
	require.EqualValues(t, 1, trace.rebases.Load())
	require.EqualValues(t, 1, trace.prepares.Load())
	require.Zero(t, trace.refusedRebases.Load())
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "admin", "project:"+ownProject))

	var requested, applied int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,applied_generation FROM kaname.binding_reconcile_work WHERE binding_id=$1`, id).Scan(&requested, &applied))
	require.Equal(t, claim.Generation, applied)
	require.GreaterOrEqual(t, requested, claim.Generation+1)
	ok, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)
	follow, err := claimDeltaTarget(t, r, queue, id, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, follow.ID)
	require.Greater(t, follow.Generation, claim.Generation)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, follow), id))
	ok, err = queue.FinishBinding(r.ctx, follow, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)
	for _, project := range projects {
		var status string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT verification_status FROM kaname.access_binding_target_members
    WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2`, id, project).Scan(&status))
		require.Equal(t, string(domain.VerificationRejected), status)
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "admin", "project:"+project))
	}
	var audited int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.audit_outbox
    WHERE event_type='iam.access_binding.containment_rejected' AND event_payload->>'binding_id'=$1
      AND event_payload->>'object_type'='iam.project' AND event_payload->>'object_id'=ANY($2::text[])`, id, projects).Scan(&audited))
	require.Equal(t, len(projects), audited)

	t.Run("ordinary write to a fresh scope invalidates the census", func(t *testing.T) {
		r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
		require.NoError(t, queue.RequestBinding(r.ctx, id, follow.Generation+1))
		work, err := claimDeltaTarget(t, r, queue, id, time.Minute)
		require.NoError(t, err)
		require.Equal(t, id, work.ID)
		trace, resume := pauseBindingDeltaSweep(t, r, work)
		_, foreignProject, _ := register(t, "delta-ordinary-write@example.invalid")
		var account domain.AccountID
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT account_id FROM kaname.projects WHERE id=$1`, foreignProject).Scan(&account))
		writer, err := r.repo.ParticipantAuthorityWriter(r.ctx, r.intent(string(account)))
		require.NoError(t, err)
		lifecycleWriterCleanup(t, writer)
		group := domain.Group{ID: domain.GroupID(ids.NewID("grp")), AccountID: account, Name: "delta-ordinary-group"}
		_, err = writer.GroupsW().Insert(r.ctx, group)
		require.NoError(t, err)
		require.NoError(t, writer.Commit(r.ctx))
		resume()
		require.EqualValues(t, 2, trace.censuses.Load(), "the extra account write invalidates the old census")
		require.EqualValues(t, 1, trace.refusedRebases.Load())
		require.EqualValues(t, 1, trace.prepares.Load(), "only the fresh census can prepare commands")
		var status string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT verification_status FROM kaname.access_binding_target_members
    WHERE binding_id=$1 AND object_type='iam.group' AND object_id=$2`, id, group.ID).Scan(&status))
		require.Equal(t, string(domain.VerificationRejected), status)
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "v_get", "iam_group:"+string(group.ID)))
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT verification_status FROM kaname.access_binding_target_members
    WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2`, id, foreignProject).Scan(&status))
		require.Equal(t, string(domain.VerificationRejected), status)
		done, err := queue.FinishBinding(r.ctx, work, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.True(t, done)
	})

	t.Run("overlap with an attested positive source invalidates the census", func(t *testing.T) {
		r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
		var completed, before int64
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT completed FROM kaname.binding_reconcile_work WHERE binding_id=$1`, id).Scan(&completed))
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&before))
		require.NoError(t, queue.RequestBinding(r.ctx, id, completed+1))
		work, err := claimDeltaTarget(t, r, queue, id, time.Minute)
		require.NoError(t, err)
		require.Equal(t, id, work.ID)
		trace, resume := pauseBindingDeltaSweep(t, r, work)
		_, foreignProject, _ := register(t, "delta-overlap@example.invalid")
		// A normally sealed registration cannot reuse an existing carrier ID.
		// Inject the conflicting key in this owner's fixture to exercise the
		// independent RR dependency gate with an otherwise genuine interval.
		tag, err := r.admin.Exec(r.ctx, `UPDATE kaname_reconcile.binding_registration_delta
    SET keys[5]=$2 WHERE previous_revision=$1`, before, id)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		resume()
		require.EqualValues(t, 2, trace.censuses.Load())
		require.EqualValues(t, 1, trace.refusedRebases.Load())
		require.EqualValues(t, 1, trace.prepares.Load(), "the census with an overlapping dependency cannot prepare rights")
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "admin", "project:"+ownProject))
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "admin", "project:"+foreignProject))
		done, err := queue.FinishBinding(r.ctx, work, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.True(t, done)
	})
}

func TestBindingRegistrationDeltaMigrationRoundTrip(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_binding_registration_delta.sql")
	ctx, admin, _ := authorityTestDB(t, stage)
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)

	var before, after string
	const epoch = `SELECT kaname.authority_binding_epoch_read(NULL::text[])::text`
	require.NoError(t, admin.QueryRow(ctx, epoch).Scan(&before))
	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, down.Source.Version)
	var history bool
	const exists = `SELECT to_regnamespace('kaname_reconcile') IS NOT NULL OR EXISTS(
    SELECT FROM pg_trigger WHERE tgrelid='kaname.authority_binding_epoch'::regclass AND tgname='binding_registration_delta')`
	require.NoError(t, admin.QueryRow(ctx, exists).Scan(&history))
	require.False(t, history)
	require.NoError(t, admin.QueryRow(ctx, epoch).Scan(&after))
	require.Equal(t, before, after)

	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, up.Source.Version)
	require.NoError(t, admin.QueryRow(ctx, `SELECT to_regclass('kaname_reconcile.binding_registration_delta') IS NOT NULL AND EXISTS(
    SELECT FROM pg_trigger WHERE tgrelid='kaname.authority_binding_epoch'::regclass AND tgname='binding_registration_delta')`).Scan(&history))
	require.True(t, history)
	require.NoError(t, admin.QueryRow(ctx, epoch).Scan(&after))
	require.Equal(t, before, after)
}

// Each direction crosses the RR/RC boundary of a paused project publication.
// The command must select the installed ABI and preserve all rejection effects.
func TestBindingRejectionLocksetRollsAcrossPublication(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_binding_rejection_lockset.sql")
	r := writerProtocolRig(t, stage)
	a := seedBindingPublicationTarget(t, r, r.a, "roll_a", "project")
	b := seedBindingPublicationTarget(t, r, r.b, "roll_b", "project")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	provider := historicalMigrationProvider(t, r, stage)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "rejection-migration")
	for i, pair := range [][2]bindingPublicationTarget{{a, b}, {b, a}} {
		target, foreign := pair[0], pair[1]
		require.NoError(t, queue.RequestBinding(r.ctx, target.binding, 1))
		claim, err := queue.ClaimBinding(r.ctx, time.Minute)
		require.NoError(t, err)
		require.Equal(t, target.binding, claim.ID)
		trace, resume := pauseBindingDeltaSweep(t, r, claim)
		stageAssertBeforeEntry(t, r, trace.stageQueryBarrier)
		if i == 0 {
			down, err := provider.Down(r.ctx)
			require.NoError(t, err)
			require.Equal(t, stage.version, down.Source.Version)
		} else {
			up, err := provider.UpByOne(r.ctx)
			require.NoError(t, err)
			require.Equal(t, stage.version, up.Source.Version)
		}
		var valid, installed bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_full_contract_storage_v3(),
            to_regprocedure('kaname.authority_binding_stage_apply_rejections_v2(text,integer,integer)') IS NOT NULL`).Scan(&valid, &installed))
		require.True(t, valid)
		require.Equal(t, i == 1, installed)
		resume()
		require.EqualValues(t, i+1, trace.rejectionABI.Load())
		require.EqualValues(t, 1, trace.censuses.Load())
		ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.True(t, ack)
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", "project:"+string(target.project)))
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", "project:"+string(foreign.project)))
		members, audits := bindingRejectionEffects(t, r, target.binding)
		require.NotEmpty(t, members)
		require.NotEmpty(t, audits)
		require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, target.binding))
		again, repeated := bindingRejectionEffects(t, r, target.binding)
		require.ElementsMatch(t, members, again)
		require.ElementsMatch(t, audits, repeated)
	}
}
