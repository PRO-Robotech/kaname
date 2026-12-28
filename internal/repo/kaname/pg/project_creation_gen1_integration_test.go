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
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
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
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	callers := map[string]context.Context{
		owner:  globalOperationLogin(t, r.ctx, r.admin, r.runtime, owner, "gp01"),
		editor: globalOperationLogin(t, r.ctx, r.admin, r.runtime, editor, "gp02"),
	}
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
		op, err := handler.Create(callers[actor], req)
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
			state := readOperationExecution(t, r.ctx, r.admin, done.ID)
			require.NotNil(t, state.token)
			require.NotNil(t, state.effect)
			require.Equal(t, "applied", *state.effect)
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
	installProjectCreationGen1(t, r, seatName)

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
			if phase == "active" {
				setGen1Suspension(t, r, r.a, true)
				snap := sevenCRUDSnapshot(t, w)
				target := domain.Project{ID: domain.ProjectID(rawID), AccountID: account.ID, Name: domain.ProjectName(name), Labels: domain.Labels{"team": "blue"}}
				actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(owner)}
				_, e := writer.CreateProject(declarerCtx(r.ctx, owner), target, actor)
				require.ErrorIs(t, e, iamerr.ErrPermissionDenied)
				require.Equal(t, snap, sevenCRUDSnapshot(t, w))
				setGen1Suspension(t, r, r.a, false)
			}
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

			engine := projectCreationGen1Reconciler(t, r)
			assertProjectCreationHolder(t, w, engine, bindingID, id, holder)
			if phase == "active" {
				w.owner = owner
				assertEnrolledProjectHistory(t, w, writer)
			}
		})
	}
}

func TestProjectCreateGen1SignedPublicInitialAccessLabels(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			r, ownerRepo := writerProtocolRigBeforePreparation(t)
			account, _ := sevenCRUDSeedAccount(t, r, "gen1-label-parent")
			r.a = string(account.ID)
			owner := string(account.OwnerUserID)
			seedMembership(t, r.ctx, r.admin, account.OwnerUserID, account.ID, "ACTIVE")
			holder := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-label-holder")
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, holder)
			require.NoError(t, err)
			seedMembership(t, r.ctx, r.admin, domain.UserID(holder), account.ID, "ACTIVE")
			foreign, _ := sevenCRUDSeedAccount(t, r, "gen1-label-foreign")
			seedMembership(t, r.ctx, r.admin, foreign.OwnerUserID, foreign.ID, "ACTIVE")
			_, err = r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=NULL WHERE id=$1`, foreign.OwnerUserID)
			require.NoError(t, err)
			blocked, _ := sevenCRUDSeedAccount(t, r, "gen1-label-blocked")
			seedMembership(t, r.ctx, r.admin, blocked.OwnerUserID, blocked.ID, "ACTIVE")
			_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users
				SET email_verified_at=clock_timestamp(),invite_status='BLOCKED' WHERE id=$1`, blocked.OwnerUserID)
			require.NoError(t, err)
			var otherOwner domain.UserID
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, r.b).Scan(&otherOwner))
			seedMembership(t, r.ctx, r.admin, otherOwner, domain.AccountID(r.b), "ACTIVE")

			declare := func(accountID, project, resource, key string, values ...string) kanamepg.InitialAccessLabelApply {
				t.Helper()
				d, err := ownerRepo.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
					Account: accountID, Project: project, Module: "iam", Resource: resource, Key: key, Values: values,
				})
				require.NoError(t, err)
				return kanamepg.InitialAccessLabelApply{
					Account: accountID, Project: project, DefinitionID: domain.AccessLabelDefinitionID(d.ID), ExpectedRevision: d.Revision,
				}
			}
			team := declare(r.a, "", "project", "team", "managed", "cluster")
			declare(r.a, "", "project", "restricted", "internal")
			otherResource := declare(r.a, "", "account", "classification", "internal")
			unverified := declare(string(foreign.ID), "", "project", "classification", "internal")
			blockedApply := declare(string(blocked.ID), "", "project", "classification", "internal")
			existing := seedMetadataActualProject(t, r, "gen1-initial-existing")
			projectScope := declare(r.a, string(existing.ID), "project", "project_only", "managed")

			binding := groupLifecycleBinding(t, r, r.a, holder, "gen1_project_protected_reader", domain.Rule{
				Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{"team": "managed"},
			})
			scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID},
				holder, "gen1_project_cluster_reader", domain.Rule{
					Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
					MatchAccessLabels: map[string]string{"team": "cluster"},
				})
			projectCreationSeedOwnerProjection(t, r)
			require.NoError(t, ownerRepo.PrepareAuthorityBundle(r.ctx, r.bundle))
			seat, seatName, _ := roleActorFiniteLogin(t, r)
			installProjectCreationGen1(t, r, seatName)
			if phase == "active" {
				require.NoError(t, ownerRepo.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			writer, err := kanamepg.NewStagedProjectCreation(r.ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
			require.NoError(t, err)
			require.NotNil(t, writer)
			plans, err := authzmodel.New(r.bundle.ModelSource())
			require.NoError(t, err)
			w := sevenCRUDPublicWorld{r: r, ctx: r.ctx, ops: operations.NewRepo(r.runtime, "kaname"), actor: owner,
				door: authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))}
			engine := projectCreationGen1Reconciler(t, r)
			usecase := projectapp.NewCreateProjectUseCase(r.repo, w.ops).
				WithProjectCreateCommand(tracedEnrolledProjectCreation{ProjectCreationWriter: writer, test: t}).
				WithObjectReconciler(engine)
			get := projectapp.NewGetProjectUseCase(r.repo).WithRelationStore(w.door)
			handler := projectapp.NewHandler(usecase, nil, nil, get, nil)
			caller := declarerCtx(r.ctx, owner)

			invoke := func(name string, labels, protected map[string]string, denial string) *iamv1.Project {
				t.Helper()
				op, err := handler.Create(caller, &iamv1.CreateProjectRequest{
					AccountId: r.a, Name: name, Labels: labels, AccessLabels: protected,
				})
				require.NoError(t, err)
				require.NotNil(t, op)
				done := awaitOperation(t, r.ctx, w.ops, op.GetId())
				var metadata iamv1.CreateProjectMetadata
				require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
				require.NotEmpty(t, metadata.GetProjectId())
				require.Equal(t, r.a, metadata.GetAccountId())
				if denial != "" {
					require.NotNil(t, done.Error)
					require.Equal(t, codes.PermissionDenied, status.FromProto(done.Error).Code(), done.Error.Message)
					require.Contains(t, done.Error.Message, denial)
					require.Nil(t, done.Response)
					require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.projects WHERE id=$1`, metadata.GetProjectId()))
					return nil
				}
				require.Nil(t, done.Error)
				require.NotNil(t, done.Response)
				var project iamv1.Project
				require.NoError(t, done.Response.UnmarshalTo(&project))
				require.Equal(t, metadata.GetProjectId(), project.GetId())
				require.Equal(t, r.a, project.GetAccountId())
				require.Equal(t, labels, project.GetLabels())
				require.Equal(t, protected, project.GetAccessLabels())
				sevenCRUDCommitted(t, w, "iam.project.created", "project", "iam.project", project.GetId())
				return &project
			}
			const applyDenied = "Apply access label authority denied"
			ordinaryLabels := map[string]string{"team": "ordinary"}
			protection := map[string]string{"team": "managed"}
			before := sevenCRUDSnapshot(t, w)
			invoke("gen1-before-apply", ordinaryLabels, protection, applyDenied)
			_, err = r.repo.IssueInitialStagedAccountAccessLabelApply(r.ctx, team, r.bundle)
			requireAccessDefinitionSQLState(t, err, "42501")
			stale := team
			stale.ExpectedRevision++
			wrongAccount := team
			wrongAccount.Account = r.b
			for _, refused := range []kanamepg.InitialAccessLabelApply{stale, wrongAccount, otherResource, unverified, blockedApply} {
				_, err = ownerRepo.IssueInitialStagedAccountAccessLabelApply(r.ctx, refused, r.bundle)
				requireAccessDefinitionSQLState(t, err, "42501")
			}
			_, err = ownerRepo.IssueInitialStagedAccountAccessLabelApply(r.ctx, projectScope, r.bundle)
			require.ErrorContains(t, err, "на уровне аккаунта")
			projectScope.Project = ""
			_, err = ownerRepo.IssueInitialStagedAccountAccessLabelApply(r.ctx, projectScope, r.bundle)
			requireAccessDefinitionSQLState(t, err, "42501")
			require.Equal(t, before, sevenCRUDSnapshot(t, w))
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.authority_initial_access_label_apply_issuance`))
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.authority_role_access_label_rule`))

			issued, err := ownerRepo.IssueInitialStagedAccountAccessLabelApply(r.ctx, team, r.bundle)
			require.NoError(t, err)
			repeated, err := ownerRepo.IssueInitialStagedAccountAccessLabelApply(r.ctx, team, r.bundle)
			require.NoError(t, err)
			require.Equal(t, issued, repeated)
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.authority_initial_access_label_apply_issuance`))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.authority_role_access_label_rule`))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*)
				FROM ONLY kaname.authority_initial_access_label_apply_issuance i
				JOIN ONLY kaname.authority_role_access_label_rule p ON p.role_id=i.role_id AND p.definition_id=i.definition_id
				JOIN ONLY kaname.roles r ON r.id=i.role_id AND r.account_id=i.account_id
				JOIN ONLY kaname.access_bindings b ON b.id=i.binding_id AND b.role_id=i.role_id
				JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
				WHERE i.definition_id=$1::uuid AND i.definition_revision=$2 AND i.account_id=$3 AND i.project_id=''
				  AND i.recipient_user_id=$4 AND i.role_id=$5 AND i.binding_id=$6
				  AND r.rules=jsonb_build_array(jsonb_build_object('module','iam','resources',jsonb_build_array('accessLabel'),
				      'verbs',jsonb_build_array('apply'),'resource_names',jsonb_build_array(i.definition_id::text)))
				  AND r.live AND NOT r.is_system AND r.permissions='[]'::jsonb
				  AND b.resource_type='account' AND b.resource_id=i.account_id AND b.status='ACTIVE'
				  AND b.grant_capability_version=1 AND NOT b.deletion_protection
				  AND b.subject_type='user' AND b.subject_id=i.recipient_user_id
				  AND s.subject_type=b.subject_type AND s.subject_id=b.subject_id
				  AND (SELECT count(*) FROM ONLY kaname.access_binding_subjects WHERE binding_id=b.id)=1
				  AND p.xmin=i.xmin AND r.xmin=i.xmin AND b.xmin=i.xmin AND s.xmin=i.xmin`,
				team.DefinitionID, team.ExpectedRevision, r.a, owner, issued.RoleID, issued.BindingID))

			before = sevenCRUDSnapshot(t, w)
			invoke("gen1-without-apply", nil, map[string]string{"restricted": "internal"}, applyDenied)
			invoke("gen1-without-grant", ordinaryLabels, map[string]string{"team": "cluster"}, "Grant authority denied")
			require.Equal(t, before, sevenCRUDSnapshot(t, w))

			project := invoke("gen1-protected", ordinaryLabels, protection, "")
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples
				WHERE binding_id=$1 AND member_object_type='iam.project' AND member_object_id=$2 AND fga_user=$3
				AND relation='v_get' AND object='project:'||$2`, binding, project.GetId(), "user:"+holder))
			read, err := handler.Get(declarerCtx(r.ctx, holder), &iamv1.GetProjectRequest{ProjectId: project.GetId()})
			require.NoError(t, err)
			require.Equal(t, project.GetLabels(), read.GetLabels())
			require.Equal(t, project.GetAccessLabels(), read.GetAccessLabels())
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.projects p
				JOIN ONLY kaname.audit_outbox a ON a.event_type='iam.project.created' AND a.event_payload->>'resource_id'=p.id
				WHERE p.id=$1 AND p.labels='{"team":"ordinary"}' AND p.access_labels='{"team":"managed"}' AND a.xmin=p.xmin
				  AND a.event_payload=jsonb_build_object('actor',$2::text,'resource_type','project','resource_id',p.id,
				      'account_id',p.account_id,'name',p.name,'access_labels',p.access_labels)`, project.GetId(), owner))

			ordinary := invoke("gen1-ordinary", map[string]string{"team": "managed"}, nil, "")
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.projects p
				JOIN ONLY kaname.audit_outbox a ON a.event_type='iam.project.created' AND a.event_payload->>'resource_id'=p.id
				WHERE p.id=$1 AND p.labels='{"team":"managed"}' AND p.access_labels='{}' AND a.xmin=p.xmin
				  AND a.event_payload=jsonb_build_object('actor',$2::text,'resource_type','project','resource_id',p.id,
				      'account_id',p.account_id,'name',p.name)`, ordinary.GetId(), owner))
			_, err = handler.Get(declarerCtx(r.ctx, holder), &iamv1.GetProjectRequest{ProjectId: ordinary.GetId()})
			require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
		})
	}
}

func installProjectCreationGen1(t *testing.T, r protocolRig, seatName string) {
	t.Helper()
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
}

func projectCreationGen1Reconciler(t *testing.T, r protocolRig) *reconcile.Reconciler {
	t.Helper()
	resource, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	objects, err := resource.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	source := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.runtime, source), slog.Default(), source)
	require.NoError(t, engine.WithObjectReconciler(objects))
	return engine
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
