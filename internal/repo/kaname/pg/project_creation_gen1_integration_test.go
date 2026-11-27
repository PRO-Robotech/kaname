// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestProjectCreateGen1SignedPublicHeldGrant(t *testing.T) {
	r, ownerRepo := writerProtocolRigBeforePreparation(t)
	account, _ := sevenCRUDSeedAccount(t, r, "gen1-project-parent")
	r.a = string(account.ID)
	owner := string(account.OwnerUserID)
	editor := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-project-editor")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-project-recipient")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp()
		WHERE id=ANY($1::text[])`, []string{owner, editor, holder})
	require.NoError(t, err)
	for _, user := range []string{editor, holder} {
		seedMembership(t, r.ctx, r.admin, domain.UserID(user), account.ID, "ACTIVE")
	}
	sevenCRUDSystemRelation(t, r, editor, "account", r.a, "editor")
	bindingID := groupLifecycleBinding(t, r, r.a, holder, "gen1_project_reader", domain.Rule{
		Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"},
	})
	projectCreationSeedOwnerProjection(t, r)
	require.NoError(t, ownerRepo.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	seatRepo := kanamepg.New(seat, nil)
	ops := operations.NewRepo(r.runtime, "kaname")
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	w := sevenCRUDPublicWorld{r: r, ctx: r.ctx, ops: ops, actor: owner,
		door: authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))}
	create := func(t *testing.T, writer kaname.ProjectCreationWriter, actor, name string, code codes.Code) string {
		t.Helper()
		if writer != nil {
			writer = tracedEnrolledProjectCreation{ProjectCreationWriter: writer, test: t}
		}
		handler := projectapp.NewHandler(projectapp.NewCreateProjectUseCase(r.repo, ops).
			WithProjectCreateCommand(writer), nil, nil, nil, nil)
		req := &iamv1.CreateProjectRequest{AccountId: r.a, Name: name, Labels: map[string]string{"team": "blue"}}
		op, err := handler.Create(declarerCtx(r.ctx, actor), req)
		require.NoError(t, err)
		require.NotNil(t, op)
		done := awaitOperation(t, r.ctx, ops, op.GetId())
		var metadata iamv1.CreateProjectMetadata
		require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
		require.NotEmpty(t, metadata.GetProjectId())
		require.Equal(t, r.a, metadata.GetAccountId())
		if code == codes.OK {
			require.Nil(t, done.Error)
			require.NotNil(t, done.Response)
		} else {
			require.NotNil(t, done.Error)
			require.Equal(t, code, status.FromProto(done.Error).Code(), done.Error.Message)
			require.Nil(t, done.Response)
			if code == codes.PermissionDenied {
				require.Contains(t, done.Error.Message, "Grant authority denied")
			}
		}
		return metadata.GetProjectId()
	}
	writer, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seatRepo, r.bundle)
	require.NoError(t, err)
	require.Nil(t, writer)
	before := sevenCRUDSnapshot(t, w)
	const operationsByAccount = `SELECT count(*) FROM ONLY kaname.operations WHERE account_id=$1`
	beforeOps := sevenCRUDCount(t, w, operationsByAccount, r.a)
	refusal := projectapp.NewHandler(projectapp.NewCreateProjectUseCase(r.repo, ops).
		WithProjectCreateCommand(writer), nil, nil, nil, nil)
	op, err := refusal.Create(declarerCtx(r.ctx, owner), &iamv1.CreateProjectRequest{AccountId: r.a, Name: "project-before-enrollment"})
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, op)
	require.Equal(t, beforeOps, sevenCRUDCount(t, w, operationsByAccount, r.a))
	require.Equal(t, before, sevenCRUDSnapshot(t, w))
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, install)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
	require.NoError(t, err)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`, r.role, seatName)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))

	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			if phase == "active" {
				require.NoError(t, ownerRepo.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			writer, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, seatRepo, r.bundle)
			require.NoError(t, err)
			require.NotNil(t, writer)
			allowed, err := w.door.Check(r.ctx, "user:"+editor, "editor", "account:"+r.a)
			require.NoError(t, err)
			require.True(t, allowed)
			allowed, err = w.door.Check(r.ctx, "user:"+editor, "admin", "account:"+r.a)
			require.NoError(t, err)
			require.False(t, allowed)

			rawID := ids.NewID(domain.PrefixProject)
			_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'default')`, rawID, r.a)
			requireAccessDefinitionSQLState(t, err, "42501")
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1`, rawID))
			var accessible bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1::regrole,
				'kaname.authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)','EXECUTE')`, r.role).Scan(&accessible))
			require.False(t, accessible)

			name := "project-gen1-" + phase
			before := sevenCRUDSnapshot(t, w)
			denied := create(t, writer, editor, name, codes.PermissionDenied)
			require.Equal(t, before, sevenCRUDSnapshot(t, w))
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1`, denied))
			id := create(t, writer, owner, name, codes.OK)
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1 AND account_id=$2 AND name=$3 AND labels='{"team":"blue"}'`, id, r.a, name))
			sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", id)
			sevenCRUDFact(t, w, "account:"+r.a, "account", "project:"+id, true)
			sevenCRUDFact(t, w, "cluster:"+domain.ClusterSingletonID, "cluster", "project:"+id, true)
			require.Equal(t, 2, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.fga_outbox
				WHERE event_type='fga.tuple.write' AND payload->>'object'='project:'||$1`, id))

			resource, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
			require.NoError(t, err)
			objects, err := resource.NewObjectReconciler(slog.Default())
			require.NoError(t, err)
			source := rolePolicyCatalog(t, r)
			engine := reconcile.New(kanamepg.NewReconcileAdapter(r.runtime, source), slog.Default(), source)
			require.NoError(t, engine.WithObjectReconciler(objects))
			assertProjectCreationHolder(t, w, engine, bindingID, id, holder)
		})
	}
}

type tracedEnrolledProjectCreation struct {
	kaname.ProjectCreationWriter
	test *testing.T
}

func (w tracedEnrolledProjectCreation) CreateProject(ctx context.Context, project domain.Project, actor domain.Subject) (domain.Project, error) {
	created, err := w.ProjectCreationWriter.CreateProject(ctx, project, actor)
	if err != nil {
		w.test.Logf("signed Gen1 Project.Create writer: %v", err)
	}
	return created, err
}
