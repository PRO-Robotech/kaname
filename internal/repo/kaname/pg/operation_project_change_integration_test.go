// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOperationTarget_OrphanMustNotGuessProjectOutcome(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	caller := l.presented(t, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	add := func(name string) string {
		t.Helper()
		id := ids.NewID(domain.PrefixProject)
		_, err := pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,$3)`, id, string(l.a), name)
		require.NoError(t, err)
		return id
	}
	keep, remove := add("existing"), add("removed")
	upd := operationFor(t, caller, &iamv1.UpdateProjectMetadata{ProjectId: keep, AccountId: string(l.a)})
	del := operationFor(t, caller, &iamv1.DeleteProjectMetadata{ProjectId: remove, AccountId: string(l.a)})
	require.NoError(t, repo.Create(caller, upd))
	require.NoError(t, repo.Create(caller, del))
	storage := pg.New(pool, nil)
	keepGroup := seedGroup(t, ctx, storage, l.a, "orphan-keep-group")
	removeGroup := seedGroup(t, ctx, storage, l.a, "orphan-delete-group")
	keepSA := seedSA(t, ctx, storage, l.a, "orphan-keep-sa")
	removeSA := seedSA(t, ctx, storage, l.a, "orphan-delete-sa")
	pending := []operations.Operation{
		operationFor(t, caller, &iamv1.UpdateGroupMetadata{GroupId: string(keepGroup.ID), AccountId: string(l.a)}),
		operationFor(t, caller, &iamv1.DeleteGroupMetadata{GroupId: string(removeGroup.ID), AccountId: string(l.a)}),
		operationFor(t, caller, &iamv1.UpdateServiceAccountMetadata{ServiceAccountId: string(keepSA.ID), AccountId: string(l.a)}),
		operationFor(t, caller, &iamv1.DeleteServiceAccountMetadata{ServiceAccountId: string(removeSA.ID), AccountId: string(l.a)}),
	}
	for _, op := range pending {
		_, err := repo.AdmitResourceChange(caller, op)
		require.NoError(t, err)
	}
	pending = append(pending, upd, del)
	// No account-anchored worker ran either. A surviving invitation or
	// an already absent pair is not proof of this worker's effect.
	person := l.first.ctx.UserID
	for _, op := range []operations.Operation{
		operationFor(t, caller, &iamv1.CreateMembershipMetadata{UserId: person, AccountId: string(l.a)}),
		operationFor(t, caller, &iamv1.ResendInviteMetadata{UserId: person, AccountId: string(l.a)}),
		operationFor(t, caller, &iamv1.RemoveUserFromAccountMetadata{UserId: ids.NewID(domain.PrefixUser), AccountId: string(l.a)}),
	} {
		require.NoError(t, repo.Create(caller, op))
		pending = append(pending, op)
	}
	// No worker ran. Each update still has its original object. Other
	// transactions deleted the objects named by the pending deletions.
	_, err = pool.Exec(ctx, "DELETE FROM kaname.groups WHERE id=$1", string(removeGroup.ID))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.service_accounts WHERE id=$1", string(removeSA.ID))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", remove)
	require.NoError(t, err)
	sweep := operations.NewReconciler(pool, operationresolver.New(pg.New(pool, nil), nil, nil), operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Nanosecond})
	n, err := sweep.Sweep(ctx)
	require.NoError(t, err)
	require.EqualValues(t, len(pending), n)
	for _, op := range pending {
		t.Run(op.Metadata.TypeUrl, func(t *testing.T) {
			got, err := repo.Get(ctx, op.ID)
			require.NoError(t, err)
			require.True(t, got.Done)
			require.NotNil(t, got.Error, "an interrupted command must not be reported as a successful write")
			require.Nil(t, got.Response)
		})
	}
}

func TestOperationTarget_FullProjectChange(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	t.Run("update-and-no-op", func(t *testing.T) {
		w := metadataFixture(t, false)
		c := globalOperationLogin(t, w.r.ctx, w.r.admin, w.r.runtime, w.actor, "wh93")
		repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
		require.NoError(t, err)
		p := project.NewUpdateProjectUseCase(w.full, repo).WithRelationStore(w.door, nil).WithProjectMetadataWriter(w.factory)
		description := domain.Description("specific committed project description")
		for range 2 {
			pending, err := p.Execute(c, project.UpdateProjectInput{ID: w.project.ID, Description: &description, UpdateMask: []string{"description"}})
			require.NoError(t, err)
			got := awaitOperation(t, w.r.ctx, repo, pending.ID)
			require.Nil(t, got.Error)
			var saved iamv1.Project
			require.NoError(t, got.Response.UnmarshalTo(&saved))
			require.Equal(t, string(w.project.ID), saved.Id)
			require.Equal(t, string(description), saved.Description)
		}
	})
	t.Run("delete", func(t *testing.T) {
		w := sevenCRUDPublicFixture(t, "project.delete", "")
		c := globalOperationLogin(t, w.ctx, w.r.admin, w.r.runtime, w.actor, "wh94")
		repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
		require.NoError(t, err)
		op, err := project.NewDeleteProjectUseCase(w.full, repo).WithProjectDeleteWriter(w.factory).Execute(c, w.project.ID)
		require.NoError(t, err)
		got := awaitOperation(t, w.r.ctx, repo, op.ID)
		require.Nil(t, got.Error)
		require.Equal(t, "type.googleapis.com/google.protobuf.Empty", got.Response.GetTypeUrl())
		require.Zero(t, sevenCRUDCount(t, w, "SELECT count(*) FROM kaname.projects WHERE id=$1", string(w.project.ID)))
	})
}

// Hold an actual detached worker after admission and before its writer.
type pausedProjectWriter struct {
	*pg.Repository
	entered chan struct{}
	resume  chan struct{}
}

func (p *pausedProjectWriter) Writer(ctx context.Context) (kaname.Writer, error) {
	close(p.entered)
	select {
	case <-p.resume:
		return p.Repository.Writer(ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestOperationTarget_ProjectChangeRejectsReplacement(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	caller := l.presented(t, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	storage := pg.New(pool, nil)
	for _, action := range []string{"update", "delete"} {
		t.Run(action, func(t *testing.T) {
			id := ids.NewID(domain.PrefixProject)
			insert := func(name string) {
				t.Helper()
				_, err := pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name,description) VALUES($1,$2,$3,'untouched')`, id, string(l.a), name)
				require.NoError(t, err)
			}
			insert("initial-" + action)
			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			defer release()
			var op *operations.Operation
			var err error
			if action == "delete" {
				op, err = project.NewDeleteProjectUseCase(barrier, repo).Execute(caller, domain.ProjectID(id))
			} else {
				description := domain.Description("stale command")
				op, err = project.NewUpdateProjectUseCase(barrier, repo).Execute(caller, project.UpdateProjectInput{ID: domain.ProjectID(id), Description: &description, UpdateMask: []string{"description"}})
			}
			require.NoError(t, err)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("worker never reached the writer")
			}
			_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", id)
			require.NoError(t, err)
			insert("replacement-" + action)
			e := &removalEnv{pool: pool, repo: storage, ops: repo}
			grant := e.grantOn(t, "project", id, domain.UserID(l.first.ctx.UserID))
			release()
			got := awaitOperation(t, ctx, repo, op.ID)
			require.NotNil(t, got.Error)
			require.Nil(t, got.Response)
			var intact bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.projects p JOIN kaname.access_bindings b ON b.resource_id=p.id
     WHERE p.id=$1 AND p.description='untouched' AND b.id=$2 AND b.status='ACTIVE')`, id, string(grant)).Scan(&intact))
			require.True(t, intact)
		})
	}
}

func TestOperationTarget_ProjectChangeCommitAndCancellation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	caller := l.presented(t, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	owned := repo.PublicReads().(operations.OwnedOperationRepo)
	storage := pg.New(pool, nil)
	id := ids.NewID(domain.PrefixProject)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'test-atomic')`, id, string(l.a))
	require.NoError(t, err)
	admit := func() (operations.Operation, kaname.ProjectChange) {
		t.Helper()
		op := operationFor(t, caller, &iamv1.DeleteProjectMetadata{ProjectId: id, AccountId: string(l.a)})
		change, err := repo.AdmitProjectChange(caller, op)
		require.NoError(t, err)
		return op, change
	}
	canceled, late := admit()
	worker := operations.WithPrincipal(context.Background(), canceled.Principal)
	owner := operations.OwnerFromPrincipal(canceled.Principal)
	_, err = owned.CancelOwned(caller, canceled.ID, owner)
	require.NoError(t, err)
	w, err := storage.Writer(worker)
	require.NoError(t, err)
	_, err = late(worker, w, domain.ProjectID(id), l.a)
	require.Error(t, err)
	require.NoError(t, w.Rollback(worker))
	op, change := admit()
	for _, commit := range []bool{false, true} {
		w, err = storage.Writer(worker)
		require.NoError(t, err)
		finish, err := change(worker, w, domain.ProjectID(id), l.a)
		require.NoError(t, err)
		require.NoError(t, w.ProjectsW().Delete(worker, domain.ProjectID(id)))
		reply, err := anypb.New(&emptypb.Empty{})
		require.NoError(t, err)
		require.NoError(t, finish(worker, reply))
		if commit {
			require.NoError(t, w.Commit(worker))
		} else {
			require.NoError(t, w.Rollback(worker))
		}
		got, err := repo.Get(ctx, op.ID)
		require.NoError(t, err)
		require.Equal(t, commit, got.Done)
		var present bool
		require.NoError(t, pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM kaname.projects WHERE id=$1)", id).Scan(&present))
		require.Equal(t, !commit, present)
	}
	// No separate MarkDone. The commit survives a lost worker and a late cancel.
	_, err = owned.CancelOwned(caller, op.ID, owner)
	require.ErrorIs(t, err, operations.ErrAlreadyDone)
	got, err := repo.Get(ctx, op.ID)
	require.NoError(t, err)
	require.Nil(t, got.Error)
	require.Equal(t, "type.googleapis.com/google.protobuf.Empty", got.Response.GetTypeUrl())
}
