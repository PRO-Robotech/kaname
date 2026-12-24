// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type projectCreateCommitQueryKey struct{}

type projectCreateCommitQuery struct {
	projectID string
	commit    bool
}

type projectCreateCommitTrace struct {
	mu        sync.Mutex
	projectID string
	held      bool
	reached   chan string
	release   chan struct{}
	result    chan error
}

func (q *projectCreateCommitTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	sql := strings.TrimSpace(data.SQL)
	if strings.HasPrefix(sql, "INSERT INTO kaname.resource_reconcile_outbox(") && len(data.Args) == 5 &&
		data.Args[1] == shared.ReconcileEventUpsert && data.Args[2] == "iam.project" {
		id, _ := data.Args[3].(string)
		return context.WithValue(ctx, projectCreateCommitQueryKey{}, projectCreateCommitQuery{projectID: id})
	}
	if !strings.EqualFold(sql, "commit") {
		return ctx
	}
	q.mu.Lock()
	id := q.projectID
	if id == "" || q.held {
		q.mu.Unlock()
		return ctx
	}
	q.held = true
	q.mu.Unlock()

	q.reached <- id
	select {
	case <-q.release:
	case <-ctx.Done():
	}
	return context.WithValue(ctx, projectCreateCommitQueryKey{}, projectCreateCommitQuery{commit: true})
}

func (q *projectCreateCommitTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	event, tracked := ctx.Value(projectCreateCommitQueryKey{}).(projectCreateCommitQuery)
	if !tracked {
		return
	}
	if event.commit {
		q.result <- data.Err
		return
	}
	if event.projectID != "" && data.Err == nil && data.CommandTag.RowsAffected() == 1 {
		q.mu.Lock()
		q.projectID = event.projectID
		q.mu.Unlock()
	}
}

func TestOperationTarget_FullProjectCreateAuthorityExpiresInsideCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, source := range []string{"method", "grant", "apply"} {
		t.Run(source, func(t *testing.T) {
			t.Run("expired", func(t *testing.T) {
				testProjectCreateCommitClock(t, source, true)
			})
			t.Run("live", func(t *testing.T) {
				testProjectCreateCommitClock(t, source, false)
			})
		})
	}
}

func testProjectCreateCommitClock(t *testing.T, source string, expire bool) {
	t.Helper()
	const labelValue = "managed"
	ttl := "1 hour"
	if expire {
		ttl = "15 seconds"
	}
	var deadline time.Time
	var readerBinding domain.AccessBindingID
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	w := sevenCRUDPublicFixture(t, "project.create", "", func(w *sevenCRUDPublicWorld) {
		r := w.r
		if source != "method" {
			seedClusterAdmin(t, r.ctx, r.admin, domain.UserID(w.actor))
			writer, err := lifecycleOwner(r).Writer(r.ctx)
			require.NoError(t, err)
			defer policyFixtureRollback(writer)
			require.NoError(t, writer.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{
				User: "user:" + w.actor, Relation: "system_admin", Object: "cluster:" + cluster.ID,
			}}))
			require.NoError(t, writer.Commit(r.ctx))
		}

		var expiringBinding domain.AccessBindingID
		switch source {
		case "method":
			// The ordinary editor is selected before the structural owner arm.
			// Ownership can still authorize a fresh attempt and the Grant check.
			expiringBinding = groupLifecycleBinding(t, r, r.a, w.owner, "project_window_editor", domain.Rule{
				Module: "iam", Resources: []string{"account"}, Verbs: []string{"get", "list", "update"},
			})
		case "grant":
			// The member's separate account editor remains live. The new
			// cluster-scoped reader effect requires the actor's cluster Grant.
			readerBinding = scopedGroupLifecycleBinding(t, r, cluster, w.outsider, "project_window_grant_reader", domain.Rule{
				Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"},
			})
			require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.cluster_admin_grants
				SET granted_until=clock_timestamp()+$2::interval
				WHERE subject_type='user' AND subject_id=$1 AND cluster_id=$3 AND granted_until IS NULL
				RETURNING granted_until`, w.actor, ttl, cluster.ID).Scan(&deadline))
			return
		case "apply":
			// Both editor and cluster Grant are unbounded. Only the exact
			// definition's Apply capability has a finite lifetime.
			definition, err := lifecycleOwner(r).AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
				Account: r.a, Module: "iam", Resource: "project", Key: "team", Values: []string{labelValue, "other"},
			})
			require.NoError(t, err)
			readerBinding = scopedGroupLifecycleBinding(t, r, cluster, w.outsider, "project_window_apply_reader", domain.Rule{
				Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": labelValue},
			})
			expiringBinding = seedMetadataActualApplyForSubject(t, r,
				domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.actor)},
				domain.ScopeAnchor{Type: "account", ID: r.a}, "project_window_label_apply", nil, definition.ID)
		}
		require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.access_bindings
			SET expires_at=clock_timestamp()+$2::interval
			WHERE id=$1 AND status='ACTIVE' AND revoked_at IS NULL AND expires_at IS NULL
			RETURNING expires_at`, expiringBinding, ttl).Scan(&deadline))
	})
	if source == "method" {
		w.actor = w.owner
	}

	trace := &projectCreateCommitTrace{reached: make(chan string, 1), release: make(chan struct{}), result: make(chan error, 1)}
	releaseCommit := sync.OnceFunc(func() { close(trace.release) })
	defer releaseCommit()
	cfg := w.r.runtime.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(w.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	storage := kanamepg.New(pool, nil)
	contract, err := kanamepg.NewFullWriterContract(w.ctx, storage, w.r.bundle)
	require.NoError(t, err)
	w.full, err = storage.WithFullWriterContract(contract)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(contract.Context(context.WithoutCancel(w.ctx)), 30*time.Second)
	defer cancel()
	w.ctx = ctx
	w.factory, err = kanamepg.NewCRUDWriters(ctx, w.full, w.r.bundle)
	require.NoError(t, err)
	ops, err := kanamepg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)

	var factory kaname.ProjectCreateWriterFactory = w.factory
	var retry *observedChildFactory
	var releaseRetry func()
	if source == "method" && expire {
		retry = &observedChildFactory{
			CRUDWriters: w.factory, pauseRetry: true, arrived: make(chan struct{}, 1), release: make(chan struct{}),
		}
		releaseRetry = sync.OnceFunc(func() { close(retry.release) })
		defer releaseRetry()
		factory = retry
	}
	handler := projectapp.NewHandler(projectapp.NewCreateProjectUseCase(w.full, ops).WithProjectCreateWriter(factory), nil, nil, nil, nil)
	client := globalOperationLogin(t, ctx, w.r.admin, w.r.runtime, w.actor, "pc24")
	request := &iamv1.CreateProjectRequest{AccountId: w.r.a, Name: "project-authority-window", Labels: map[string]string{"team": "blue"}}
	if source == "apply" {
		request.AccessLabels = map[string]string{"team": labelValue}
	}
	before := sevenCRUDSnapshot(t, w)
	pending, err := handler.Create(client, request)
	require.NoError(t, err)
	require.NotNil(t, pending)
	var projectID string
	select {
	case projectID = <-trace.reached:
	case <-time.After(10 * time.Second):
		result, err := ops.Get(ctx, pending.GetId())
		require.NoError(t, err)
		t.Fatalf("Full writer did not reach COMMIT, operation = %v", result)
	}
	require.NotEmpty(t, projectID)
	assertCreateUncommitted := func() {
		t.Helper()
		persisted, err := ops.Get(ctx, pending.GetId())
		require.NoError(t, err)
		require.NotNil(t, persisted)
		require.False(t, persisted.Done)
		require.Nil(t, persisted.Response)
		var metadata iamv1.CreateProjectMetadata
		require.NoError(t, persisted.Metadata.UnmarshalTo(&metadata))
		require.Equal(t, projectID, metadata.GetProjectId())
		require.True(t, before == sevenCRUDSnapshot(t, w), "no project, fact, audit, journal or outbox changes may escape")
		var provisional bool
		require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT target_generation IS NULL AND write_proof IS NOT NULL
			FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, pending.GetId()).Scan(&provisional))
		require.True(t, provisional)
	}
	assertCreateUncommitted()

	var serverAt time.Time
	require.NoError(t, w.r.admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&serverAt))
	require.True(t, serverAt.Before(deadline), "the grant must be live until the real writer reaches COMMIT")
	if expire {
		_, err = w.r.admin.Exec(ctx, `SELECT pg_sleep(greatest(0,
			extract(epoch FROM ($1::timestamptz + interval '1 millisecond' - clock_timestamp())))::double precision)`, deadline)
		require.NoError(t, err)
		require.NoError(t, w.r.admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&serverAt))
		require.False(t, serverAt.Before(deadline), "the selected source must expire before COMMIT is sent")
	}
	releaseCommit()

	var commitErr error
	select {
	case commitErr = <-trace.result:
	case <-ctx.Done():
		t.Fatal("PostgreSQL did not answer COMMIT")
	}
	if expire {
		var serverError *pgconn.PgError
		require.ErrorAs(t, commitErr, &serverError, "the SQL transaction must reject COMMIT after the grant expires")
		require.Equal(t, "40001", serverError.Code)
		require.Equal(t, "crud_authority_window", serverError.ConstraintName)
	} else {
		require.NoError(t, commitErr)
	}
	if retry != nil {
		select {
		case <-retry.arrived:
		case <-ctx.Done():
			t.Fatal("the prepared executor did not reopen after the server aborted COMMIT")
		}
		assertCreateUncommitted()
		releaseRetry()
	}

	done := awaitDelegatedOperation(t, ctx, ops, pending.GetId())
	if expire && retry == nil {
		require.NotNil(t, done.Error)
		if source == "apply" {
			require.EqualValues(t, codes.PermissionDenied, done.Error.Code)
			require.Contains(t, done.Error.Message, "Apply access label authority denied")
		}
		require.Nil(t, done.Response)
		require.True(t, before == sevenCRUDSnapshot(t, w), "the failed COMMIT and refused retry must leave the pre-image")
		require.Zero(t, sevenCRUDCount(t, w, "SELECT count(*) FROM kaname.operation_live_target('iam.project',$1)", projectID))
		return
	}
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	var project iamv1.Project
	require.NoError(t, done.Response.UnmarshalTo(&project))
	require.Equal(t, projectID, project.GetId())
	if source == "apply" {
		require.Equal(t, request.GetAccessLabels(), project.GetAccessLabels())
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.projects
			WHERE id=$1 AND access_labels=jsonb_build_object('team',$2::text)`, projectID, labelValue))
	} else {
		require.Empty(t, project.GetAccessLabels())
	}
	require.Equal(t, 1, sevenCRUDCount(t, w, "SELECT count(*) FROM kaname.operation_live_target('iam.project',$1)", projectID))
	sevenCRUDFact(t, w, "account:"+w.r.a, "account", "project:"+projectID, true)
	sevenCRUDFact(t, w, "cluster:"+cluster.ID, "cluster", "project:"+projectID, true)
	sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", projectID)
	if readerBinding != "" {
		assertProjectCreationHolder(t, w, projectCreationGrantReconciler(t, w), readerBinding, projectID, w.outsider)
	}
}
