// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestFullProjectCreatePublicHeldGrant(t *testing.T) {
	var pool *pgxpool.Pool
	var diagnostic *roleMutationDiagnostic
	w := sevenCRUDPublicFixture(t, "project.create", "", func(w *sevenCRUDPublicWorld) {
		pool, _, diagnostic = roleActorFiniteLogin(t, w.r)
	})
	roleWriters := groupCreationRoleWriters(t, w.r, w.full, pool)
	source := rolePolicyCatalog(t, w.r)
	policy, err := kanamepg.NewGrantPolicyWriters(w.ctx, w.full, w.r.bundle)
	require.NoError(t, err)
	engine := projectCreationGrantReconciler(t, w)

	role := domain.Role{AccountID: domain.AccountID(w.r.a), Name: "project_prospective_reader",
		Rules: domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"}}}}
	roleUC := roleapp.NewCreateRoleUseCase(w.full, w.ops, source).
		WithRoleAuthorityWriter(&finiteRoleWriterDiagnostic{RolePolicyWriters: roleWriters, diagnostic: diagnostic})
	owner := declarerCtx(w.ctx, w.owner)
	roleOp, err := roleUC.Execute(owner, role)
	roleDone := sevenCRUDResult(t, w, roleOp, err, codes.OK)
	var roleMetadata iamv1.CreateRoleMetadata
	require.NoError(t, roleDone.Metadata.UnmarshalTo(&roleMetadata))
	require.NotEmpty(t, roleMetadata.GetRoleId())

	holder := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.actor)}
	materialized := make(chan error, 2)
	bindingUC := bindingapp.NewCreateAccessBindingUseCase(w.full, w.ops, source).
		WithBindingDecisions(policy).
		WithReconciler(projectGrantBindingReconciler{Reconciler: engine, materialized: materialized}).
		WithRelationStore(w.door, slog.Default())
	bindingOp, err := bindingUC.Execute(owner, domain.AccessBinding{
		RoleID: domain.RoleID(roleMetadata.GetRoleId()), Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: w.r.a,
		Subjects: []domain.Subject{holder}, Target: domain.AccessTarget{AllInScope: true},
	})
	sevenCRUDResult(t, w, bindingOp, err, codes.OK)
	// Binding.Create completes before either detached materialization. Wait for
	// both commits before capturing the state a refused Project.Create must retain.
	for range 2 {
		select {
		case err := <-materialized:
			require.NoError(t, err, "setup binding materialization")
		case <-w.ctx.Done():
			t.Fatalf("setup binding materialization did not finish: %v", w.ctx.Err())
		}
	}
	var bindingID domain.AccessBindingID
	require.NoError(t, w.r.runtime.QueryRow(w.ctx, `SELECT id FROM kaname.access_bindings
		WHERE role_id=$1 AND resource_type='account' AND resource_id=$2 AND status='ACTIVE' AND grant_capability_version=1`,
		roleMetadata.GetRoleId(), w.r.a).Scan(&bindingID))

	// Both callers reach the method. The held account owner can approve the
	// new project effects, including the selected reader and inheritance.
	for _, actor := range []string{w.actor, w.owner} {
		allowed, err := w.door.Check(w.ctx, "user:"+actor, "editor", "account:"+w.r.a)
		require.NoError(t, err)
		require.True(t, allowed)
	}
	req := &iamv1.CreateProjectRequest{AccountId: w.r.a, Name: "held-project-grant", Labels: map[string]string{"team": "blue"}}
	before := sevenCRUDSnapshot(t, w)
	denied := createProjectWithHeldGrant(t, w, req, w.actor, codes.PermissionDenied)
	require.True(t, before == sevenCRUDSnapshot(t, w), "refused project creation changed the committed state")
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1`, denied))

	id := createProjectWithHeldGrant(t, w, req, w.owner, codes.OK)
	w.actor = w.owner
	sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", id)
	sevenCRUDFact(t, w, "account:"+w.r.a, "account", "project:"+id, true)
	sevenCRUDFact(t, w, "cluster:"+domain.ClusterSingletonID, "cluster", "project:"+id, true)
	assertProjectCreationHolder(t, w, engine, bindingID, id, string(holder.ID))
}

type projectGrantBindingReconciler struct {
	*reconcile.Reconciler
	materialized chan<- error
}

func (r projectGrantBindingReconciler) ReconcileBindingForward(ctx context.Context, id domain.AccessBindingID) error {
	err := r.Reconciler.ReconcileBindingForward(ctx, id)
	r.materialized <- err
	return err
}

func (r projectGrantBindingReconciler) ReconcileObjectForwardNoStale(ctx context.Context, kind, id string) error {
	err := r.Reconciler.ReconcileObjectForwardNoStale(ctx, kind, id)
	r.materialized <- err
	return err
}

func TestFullProjectCreatePublicInitialAccessLabels(t *testing.T) {
	const managed = "managed"
	var teamBinding domain.AccessBindingID
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	w := sevenCRUDPublicFixture(t, "project.create", "", func(w *sevenCRUDPublicWorld) {
		r := w.r
		seedClusterAdmin(t, r.ctx, r.admin, domain.UserID(w.actor))
		seed, err := lifecycleOwner(r).Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(seed)
		require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{
			User: "user:" + w.actor, Relation: "system_admin", Object: "cluster:" + cluster.ID,
		}}))
		require.NoError(t, seed.Commit(r.ctx))
		for _, key := range []string{"team", "restricted"} {
			definition, err := lifecycleOwner(r).AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
				Account: r.a, Module: "iam", Resource: "project", Key: key, Values: []string{managed, "other"},
			})
			require.NoError(t, err)
			binding := scopedGroupLifecycleBinding(t, r, cluster, w.outsider, "project_protected_read_"+key, domain.Rule{
				Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{key: managed},
			})
			if key == "team" {
				teamBinding = binding
				// Apply is fixture setup. Each Create below uses the real signed writer.
				seedMetadataActualApplySource(t, r, w.owner, definition.ID)
				seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.actor)},
					domain.ScopeAnchor{Type: "account", ID: r.a}, "project_initial_apply_cluster_operator", nil, definition.ID)
			}
		}
	})
	engine := projectCreationGrantReconciler(t, w)
	ops, err := kanamepg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	usecase := projectapp.NewCreateProjectUseCase(w.full, ops).
		WithProjectCreateWriter(tracedProjectCreation{ProjectCreateWriterFactory: w.factory, test: t}).
		WithObjectReconciler(engine)
	get := projectapp.NewGetProjectUseCase(w.full).WithRelationStore(w.door)
	h := projectapp.NewHandler(usecase, nil, nil, get, nil)

	invoke := func(actor string, request *iamv1.CreateProjectRequest, denial string) *iamv1.Project {
		t.Helper()
		op, err := h.Create(declarerCtx(w.ctx, actor), request)
		require.NoError(t, err)
		require.NotNil(t, op)
		done := awaitOperation(t, w.ctx, ops, op.GetId())
		var metadata iamv1.CreateProjectMetadata
		require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
		require.NotEmpty(t, metadata.GetProjectId())
		if denial != "" {
			require.NotNil(t, done.Error)
			require.Equal(t, codes.PermissionDenied, status.FromProto(done.Error).Code())
			require.Contains(t, done.Error.Message, denial)
			require.Nil(t, done.Response)
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1`, metadata.GetProjectId()))
			return nil
		}
		require.Nil(t, done.Error)
		require.NotNil(t, done.Response)
		execution := readOperationExecution(t, w.ctx, w.r.admin, done.ID)
		require.NotNil(t, execution.effect)
		require.Equal(t, "applied", *execution.effect)
		var project iamv1.Project
		require.NoError(t, done.Response.UnmarshalTo(&project))
		require.Equal(t, metadata.GetProjectId(), project.GetId())
		return &project
	}
	request := func(name, key, value string) *iamv1.CreateProjectRequest {
		return &iamv1.CreateProjectRequest{
			AccountId: w.r.a, Name: name, Labels: map[string]string{key: "ordinary"},
			AccessLabels: map[string]string{key: value},
		}
	}
	before := sevenCRUDSnapshot(t, w)
	invoke(w.owner, request("project-grant-refusal", "team", managed), "Grant authority denied")
	require.Equal(t, before, sevenCRUDSnapshot(t, w))
	invoke(w.actor, request("project-apply-refusal", "restricted", managed), "Apply access label authority denied")
	require.Equal(t, before, sevenCRUDSnapshot(t, w))

	nonmatch := invoke(w.owner, request("project-protected-no-grant", "team", "other"), "")
	require.Equal(t, map[string]string{"team": "other"}, nonmatch.GetAccessLabels())
	allowed, err := w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "project:"+nonmatch.GetId())
	require.NoError(t, err)
	require.False(t, allowed)

	created := invoke(w.actor, request("project-protected-label", "team", managed), "")
	require.Equal(t, map[string]string{"team": "ordinary"}, created.GetLabels())
	require.Equal(t, map[string]string{"team": managed}, created.GetAccessLabels())
	sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", created.GetId())
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type='iam.project.created' AND event_payload->>'resource_id'=$1
 AND event_payload->'access_labels'=jsonb_build_object('team','managed')`, created.GetId()))
	var storedMaps bool
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT labels=jsonb_build_object('team','ordinary')
 AND access_labels=jsonb_build_object('team','managed') FROM ONLY kaname.projects WHERE id=$1`, created.GetId()).Scan(&storedMaps))
	require.True(t, storedMaps)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples
 WHERE binding_id=$1 AND member_object_type='iam.project' AND member_object_id=$2 AND fga_user=$3
 AND relation='v_get' AND object='project:'||$2`, teamBinding, created.GetId(), "user:"+w.outsider))
	read, err := h.Get(declarerCtx(w.ctx, w.outsider), &iamv1.GetProjectRequest{ProjectId: created.GetId()})
	require.NoError(t, err)
	require.Equal(t, created.GetLabels(), read.GetLabels())
	require.Equal(t, created.GetAccessLabels(), read.GetAccessLabels())
	allowed, err = w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "project:"+created.GetId())
	require.NoError(t, err)
	require.True(t, allowed)

	const failedAudit = "test_project_initial_access_label_audit_failure"
	const failedName = "project-protected-audit-failure"
	_, err = w.r.admin.Exec(w.ctx, `ALTER TABLE kaname.audit_outbox ADD CONSTRAINT `+failedAudit+`
 CHECK (event_type <> 'iam.project.created' OR event_payload->>'name' IS DISTINCT FROM '`+failedName+`')`)
	require.NoError(t, err)
	removeFault := func() {
		_, dropErr := w.r.admin.Exec(context.WithoutCancel(w.ctx),
			`ALTER TABLE kaname.audit_outbox DROP CONSTRAINT IF EXISTS `+failedAudit)
		require.NoError(t, dropErr)
	}
	t.Cleanup(removeFault)
	before = sevenCRUDSnapshot(t, w)
	observed := make(chan error, 1)
	faultHandler := projectapp.NewHandler(projectapp.NewCreateProjectUseCase(w.full, w.ops).
		WithProjectCreateWriter(tracedProjectCreation{ProjectCreateWriterFactory: w.factory, test: t, attemptError: observed}).
		WithObjectReconciler(engine), nil, nil, get, nil)
	faultRequest := request(failedName, "team", managed)
	op, err := faultHandler.Create(declarerCtx(w.ctx, w.actor), faultRequest)
	require.NoError(t, err)
	require.NotNil(t, op)
	failed := awaitOperation(t, w.ctx, w.ops, op.GetId())
	require.NotNil(t, failed.Error)
	require.Nil(t, failed.Response)
	select {
	case attemptErr := <-observed:
		var pgErr *pgconn.PgError
		require.True(t, errors.As(attemptErr, &pgErr), "%v", attemptErr)
		require.Equal(t, "23514", pgErr.Code)
		require.Equal(t, failedAudit, pgErr.ConstraintName)
	default:
		t.Fatal("the signed writer did not reach the audit insert")
	}
	require.Equal(t, before, sevenCRUDSnapshot(t, w))
	removeFault()
	retried := invoke(w.actor, faultRequest, "")
	require.Equal(t, map[string]string{"team": managed}, retried.GetAccessLabels())
	sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", retried.GetId())

	ordinary := invoke(w.owner, &iamv1.CreateProjectRequest{
		AccountId: w.r.a, Name: "project-ordinary-label", Labels: map[string]string{"team": managed},
	}, "")
	require.Empty(t, ordinary.GetAccessLabels())
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
 WHERE event_type='iam.project.created' AND event_payload->>'resource_id'=$1
 AND NOT (event_payload ? 'access_labels')`, ordinary.GetId()))
	allowed, err = w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "project:"+ordinary.GetId())
	require.NoError(t, err)
	require.False(t, allowed)
}

func TestFullProjectCreatePublicClusterHeldGrant(t *testing.T) {
	var clusterBinding domain.AccessBindingID
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	w := sevenCRUDPublicFixture(t, "project.create", "", func(world *sevenCRUDPublicWorld) {
		r := world.r
		// Bootstrap the cluster source and built-in role before the runtime
		// LOGIN is activated. The requests under test run on the signed login.
		seedClusterAdmin(t, r.ctx, r.admin, domain.UserID(world.actor))
		seed, err := lifecycleOwner(r).Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(seed)
		require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
			{User: "user:" + world.actor, Relation: "system_admin", Object: "cluster:" + cluster.ID},
		}))
		require.NoError(t, seed.Commit(r.ctx))
		clusterBinding = scopedGroupLifecycleBinding(t, r, cluster, world.outsider, "project-creation-cluster-reader", domain.Rule{
			Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"},
		})
	})
	for _, actor := range []string{w.owner, w.actor} {
		allowed, err := w.door.Check(w.ctx, "user:"+actor, "editor", "account:"+w.r.a)
		require.NoError(t, err)
		require.True(t, allowed)
	}
	matching := &iamv1.CreateProjectRequest{AccountId: w.r.a, Name: "held-cluster-project-grant", Labels: map[string]string{"team": "blue"}}
	before := sevenCRUDSnapshot(t, w)
	denied := createProjectWithHeldGrant(t, w, matching, w.owner, codes.PermissionDenied)
	require.Equal(t, before, sevenCRUDSnapshot(t, w))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1`, denied))

	// Once the selector is out of scope, the account owner can authorize the
	// existing ancestor effects. The same matching shape needs cluster Grant.
	nonmatching := &iamv1.CreateProjectRequest{AccountId: w.r.a, Name: "held-cluster-project-nonmatch", Labels: map[string]string{"team": "green"}}
	withoutHolder := createProjectWithHeldGrant(t, w, nonmatching, w.owner, codes.OK)
	allowed, err := w.door.Check(w.ctx, "user:"+w.outsider, "v_get", "project:"+withoutHolder)
	require.NoError(t, err)
	require.False(t, allowed)
	id := createProjectWithHeldGrant(t, w, matching, w.actor, codes.OK)
	sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", id)
	assertProjectCreationHolder(t, w, projectCreationGrantReconciler(t, w), clusterBinding, id, w.outsider)
}

func createProjectWithHeldGrant(t *testing.T, w sevenCRUDPublicWorld, req *iamv1.CreateProjectRequest, actor string, code codes.Code) string {
	t.Helper()
	handler := projectapp.NewHandler(projectapp.NewCreateProjectUseCase(w.full, w.ops).
		WithProjectCreateWriter(tracedProjectCreation{ProjectCreateWriterFactory: w.factory, test: t}), nil, nil, nil, nil)
	op, err := handler.Create(declarerCtx(w.ctx, actor), req)
	require.NoError(t, err)
	require.NotNil(t, op)
	done := awaitOperation(t, w.ctx, w.ops, op.GetId())
	var metadata iamv1.CreateProjectMetadata
	require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
	require.NotEmpty(t, metadata.GetProjectId())
	if code == codes.OK {
		require.Nil(t, done.Error)
		require.NotNil(t, done.Response)
	} else {
		require.NotNil(t, done.Error)
		require.Equal(t, code, status.FromProto(done.Error).Code())
		require.Contains(t, done.Error.Message, "Grant authority denied")
		require.Nil(t, done.Response)
	}
	return metadata.GetProjectId()
}

type tracedProjectCreation struct {
	kaname.ProjectCreateWriterFactory
	test         *testing.T
	attemptError chan<- error
}

func (w tracedProjectCreation) ExecutePreparedWrite(ctx context.Context, open func(context.Context) (kaname.Writer, error), action func(context.Context, kaname.Writer) error) error {
	executor, ok := w.ProjectCreateWriterFactory.(kaname.PreparedWriteExecutor)
	if !ok {
		w.test.Error("FULL Project.Create fixture requires a prepared transaction executor")
		return kaname.ErrInvalidAuthorityFencePlan
	}
	err := executor.ExecutePreparedWrite(ctx, open, action)
	if err != nil {
		w.test.Logf("FULL Project.Create transaction: %v", err)
		if w.attemptError != nil {
			w.attemptError <- err
		}
	}
	return err
}

// Project.Create holds the real built-in role projection of the owner binding
// installed by sevenCRUDSeedAccount. Run the startup seed before activation.
func projectCreationSeedOwnerProjection(t *testing.T, r protocolRig) {
	t.Helper()
	facts := rolePolicyCatalog(t, r).Facts()
	require.NoError(t, seed.SyncAllSystemRoleSelectorsWithFacts(r.ctx, r.admin, facts))
	census, err := seed.ReseedSystemRoleVerbs(r.ctx, lifecycleOwner(r), r.admin, facts, nil)
	require.NoError(t, err)
	require.True(t, census.Completed)
}

func projectCreationGrantReconciler(t *testing.T, w sevenCRUDPublicWorld) *reconcile.Reconciler {
	t.Helper()
	source := rolePolicyCatalog(t, w.r)
	membership, err := kanamepg.NewGroupMembershipParticipant(w.ctx, w.full, w.r.bundle)
	require.NoError(t, err)
	stages, err := membership.NewBindingStageParticipant(w.ctx, slog.Default())
	require.NoError(t, err)
	resource, err := kanamepg.NewResourceObjectParticipant(w.ctx, w.full, w.r.bundle)
	require.NoError(t, err)
	objects, err := resource.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(w.r.runtime, source), slog.Default(), source)
	require.NoError(t, engine.WithStagedBindingReconciler(stages))
	require.NoError(t, engine.WithObjectReconciler(objects))
	return engine
}

func assertProjectCreationHolder(t *testing.T, w sevenCRUDPublicWorld, engine *reconcile.Reconciler, binding domain.AccessBindingID, id, holder string) {
	t.Helper()
	require.NoError(t, engine.ReconcileObjectForwardNoStale(w.ctx, "iam.project", id))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples
		WHERE binding_id=$1 AND member_object_type='iam.project' AND member_object_id=$2 AND fga_user=$3
		AND relation='v_get' AND object='project:'||$2`, binding, id, "user:"+holder))
	allowed, err := w.door.Check(w.ctx, "user:"+holder, "v_get", "project:"+id)
	require.NoError(t, err)
	require.True(t, allowed)
}
