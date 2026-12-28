// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestProjectOwnerReadTracksAccountSuspension(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newClusterParticipantFixture(t, false)
	r := f.r
	storage := lifecycleOwner(r)
	owner := bindingPublicOwner(t, r)
	owned := seedProject(t, r.ctx, storage, domain.AccountID(r.a), "owner-lifecycle-owned")
	independent := seedProject(t, r.ctx, storage, domain.AccountID(r.b), "owner-lifecycle-independent")
	var otherOwner string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", r.b).Scan(&otherOwner))
	require.NotEqual(t, owner, otherOwner)
	insertAB(t, r.ctx, storage, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(owner),
		RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(independent.ID),
	})
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type, object_id, relation, subject)
 VALUES ('project',$1,'v_get',$2)`, independent.ID, "user:"+owner)
	require.NoError(t, err)
	require.NoError(t, storage.ActivateAuthorityBundle(r.ctx, r.bundle))
	control, _ := suspensionControl(t, r)
	operator, _ := suspensionLogin(t, r, f.keeper, "pws01")
	caller := globalOperationLogin(t, r.ctx, r.admin, r.runtime, owner, "pws02")
	primary := projectOwnerLifecycleReadModel(t, r)
	views := primary.PublicViews(r.repo)
	get := projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t})
	list := projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t})
	assertState := func(t *testing.T, open bool) {
		t.Helper()
		assertProjectOwnerReadState(t, r.ctx, primary, owned.ID, owner, open, open)
		assertProjectOwnerReadState(t, r.ctx, primary, independent.ID, owner, true, true, "user:"+otherOwner)
		want := []domain.ProjectID{independent.ID}
		row, err := get.Execute(caller, owned.ID)
		if open {
			require.NoError(t, err)
			require.Equal(t, owned.ID, row.ID)
			want = append(want, owned.ID)
		} else {
			require.Equal(t, codes.NotFound, status.Code(err))
		}
		row, err = get.Execute(caller, independent.ID)
		require.NoError(t, err)
		require.Equal(t, independent.ID, row.ID)
		page, next, err := list.Execute(caller, project.ListFilter{PageSize: 10})
		require.NoError(t, err)
		require.Empty(t, next)
		ids := make([]domain.ProjectID, 0, len(page))
		for _, row := range page {
			ids = append(ids, row.ID)
		}
		require.ElementsMatch(t, want, ids)
	}
	change := func(input domain.AccountAccessChange, revision int) {
		t.Helper()
		op, err := control.ChangeAccountAccess(operator, input)
		require.NoError(t, err)
		require.True(t, op.Done)
		require.Nil(t, op.Error)
		checkTransitions(t, r, revision, revision)
	}
	t.Run("before", func(t *testing.T) { assertState(t, true) })
	change(domain.AccountAccessChange{Account: owned.AccountID, Reason: domain.SuspendForAbuse, Key: "owner-read-suspend"}, 1)
	t.Run("suspended", func(t *testing.T) { assertState(t, false) })
	change(domain.AccountAccessChange{Account: owned.AccountID, Reason: domain.ResumeAfterAbuse, ExpectedRevision: 1, Key: "owner-read-resume"}, 2)
	t.Run("resumed", func(t *testing.T) { assertState(t, true) })
}

func TestProjectOwnerReadTracksOwnerAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newClusterParticipantFixture(t, false)
	r := f.r
	storage := lifecycleOwner(r)
	owner := bindingPublicOwner(t, r)
	var otherOwner string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", r.b).Scan(&otherOwner))
	owned := seedProject(t, r.ctx, storage, domain.AccountID(r.a), "owner-admission-owned")
	independent := seedProject(t, r.ctx, storage, domain.AccountID(r.b), "owner-admission-independent")
	primary := projectOwnerLifecycleReadModel(t, r)
	assertState := func(want bool) {
		t.Helper()
		assertProjectOwnerReadState(t, r.ctx, primary, owned.ID, owner, true, want)
		assertProjectOwnerReadState(t, r.ctx, primary, independent.ID, otherOwner, true, true)
	}
	assertState(true)
	mark, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=NULL WHERE id=$1`, owner)
	require.NoError(t, err)
	require.EqualValues(t, 1, mark.RowsAffected())
	assertState(false)
	mark, err = r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, owner)
	require.NoError(t, err)
	require.EqualValues(t, 1, mark.RowsAffected())
	assertState(true)

	participant, err := pg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	block := userapp.NewBlockUserUseCase(r.repo, ops).WithIdentityLifecycleWriter(participant)
	op, err := block.Execute(declarerCtx(r.ctx, f.keeper), domain.UserID(owner))
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	assertState(false)
}

func projectOwnerLifecycleReadModel(t *testing.T, r protocolRig) *pg.PrimaryAccountDecisions {
	t.Helper()
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	return pg.NewPrimaryAccountDecisions(r.runtime, plans)
}

func assertProjectOwnerReadState(t *testing.T, ctx context.Context, primary *pg.PrimaryAccountDecisions, id domain.ProjectID, user string, active, allowed bool, others ...string) {
	t.Helper()
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{AccountDecisions: primary})
	subject := "user:" + user
	verdict, err := svc.CheckRelation(ctx, service.CheckRelationRequest{Subject: subject, Relation: "v_get", Object: "project:" + string(id)})
	require.NoError(t, err)
	require.Equal(t, allowed, verdict.Allowed, "gateway decision for %s on %s", subject, id)

	ref := service.ResourceRef{Type: "project", ID: string(id)}
	require.NoError(t, primary.WithAccountDecisions(ctx, []service.ResourceRef{ref}, func(reader service.DecisionReader, _ time.Time, live []bool) error {
		require.Equal(t, []bool{active}, live)
		want := others
		if allowed {
			want = append(want, subject)
		}
		var subjects []string
		var next string
		for i := 0; i <= len(want); i++ {
			page, cursor, err := reader.ListSubjects(ctx, ref.Type, ref.ID, "v_get", 1, next)
			require.NoError(t, err)
			require.LessOrEqual(t, len(page), 1)
			subjects = append(subjects, page...)
			next = cursor
			if next == "" {
				break
			}
		}
		require.Empty(t, next)
		require.ElementsMatch(t, want, subjects)
		sources, err := reader.Sources(ctx, ref.Type, ref.ID, "v_get")
		require.NoError(t, err)
		require.ElementsMatch(t, want, sources)
		return nil
	}))
}
