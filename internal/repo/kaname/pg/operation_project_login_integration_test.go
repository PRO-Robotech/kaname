// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOperationTarget_ProjectChangeRechecksAdmittedLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, tc := range []struct {
		name           string
		deleteProject  bool
		revokeFamily   bool
		endSibling     bool
		resumeAccount  bool
		revokeIssuance bool
	}{
		{name: "update_after_logout"},
		{name: "delete_after_family_revocation", deleteProject: true, revokeFamily: true},
		{name: "update_after_sibling_logout", endSibling: true},
		{name: "update_after_account_resume", resumeAccount: true},
		{name: "update_after_issuance_revocation", revokeIssuance: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool := catalogPool(t)
			logins := twoOperationLogins(t, pool)
			require.Equal(t, logins.first.ctx.UserID, logins.second.ctx.UserID)
			require.NotEqual(t, logins.first.ctx.SessionID, logins.second.ctx.SessionID)
			require.NotEqual(t, logins.first.ctx.FamilyID, logins.second.ctx.FamilyID)
			callerA, callerB := logins.presented(t, logins.first), logins.presented(t, logins.second)
			storage := pg.New(pool, nil)
			ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
			require.NoError(t, err)
			projectA := seedProject(t, ctx, storage, logins.a, "login-project-a")
			projectB := seedProject(t, ctx, storage, logins.b, "login-project-b")
			// Пользователь владеет A, а на проекте B проходит обычную проверку editor.
			_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('project',$1,'editor',$2)`, projectB.ID, "user:"+logins.second.ctx.UserID)
			require.NoError(t, err)
			plans, err := authzmodel.Shared()
			require.NoError(t, err)
			door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(pool, plans), personmarks.New(pool))
			description := domain.Description("changed by the admitted login")
			start := func(c context.Context, repo project.Repo, id domain.ProjectID) (*operations.Operation, error) {
				if tc.deleteProject {
					return project.NewDeleteProjectUseCase(repo, ops).Execute(c, id)
				}
				return project.NewUpdateProjectUseCase(repo, ops).WithRelationStore(door, nil).Execute(c, project.UpdateProjectInput{
					ID: id, Description: &description, UpdateMask: []string{"description"},
				})
			}
			assertSuccess := func(id string, target domain.Project) {
				t.Helper()
				done := awaitOperation(t, ctx, ops, id)
				require.Nil(t, done.Error)
				require.NotNil(t, done.Response)
				if tc.deleteProject {
					require.True(t, done.Response.MessageIs(&emptypb.Empty{}))
					var exists bool
					require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.projects WHERE id=$1)`, target.ID).Scan(&exists))
					require.False(t, exists)
					return
				}
				var response iamv1.Project
				require.NoError(t, done.Response.UnmarshalTo(&response))
				require.Equal(t, string(target.ID), response.GetId())
				require.Equal(t, string(description), response.GetDescription())
				var stored string
				require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM kaname.projects WHERE id=$1`, target.ID).Scan(&stored))
				require.Equal(t, string(description), stored)
			}

			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			defer release()
			op, err := start(callerA, barrier, projectA.ID)
			require.NoError(t, err)
			require.NotNil(t, op)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("worker never reached the writer")
			}
			accepted, err := ops.Get(ctx, op.ID)
			require.NoError(t, err)
			require.False(t, accepted.Done)

			invalidate := logins.first
			if tc.endSibling {
				invalidate = logins.second
			}
			if tc.resumeAccount {
				for _, suspended := range []bool{true, false} {
					tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
 WHERE account_id=$1 AND suspended<>$2`, logins.a, suspended)
					require.NoError(t, err)
					require.EqualValues(t, 1, tag.RowsAffected())
				}
			} else if tc.revokeIssuance {
				at := time.Now().UTC()
				err := pg.NewSessionRevocationsAdapter(pool).Revoke(ctx, domain.SessionRevocation{
					TokenJTI: invalidate.at.JTI, RevokedAt: at, Reason: "user-logout",
					UserID: domain.UserID(invalidate.ctx.UserID), TTLExpiresAt: at.Add(time.Hour),
				}, "")
				require.NoError(t, err)
			} else if tc.revokeFamily {
				n, err := logins.rig.ceremony.RevokeFamily(ctx, invalidate.ctx.FamilyID, domain.FamilyRevokedByClientRevocation)
				require.NoError(t, err)
				require.EqualValues(t, 1, n)
			} else {
				w, err := pg.NewHumanSessionRepo(pool).Writer(ctx)
				require.NoError(t, err)
				defer func() { _ = w.Rollback(ctx) }()
				ended, err := w.EndSession(ctx, domain.HumanSessionID(invalidate.ctx.SessionID), time.Now().UTC(), domain.RevokeReasonLogout)
				require.NoError(t, err)
				require.True(t, ended)
				require.NoError(t, w.Commit(ctx))
			}
			release()

			if tc.endSibling {
				assertSuccess(op.ID, projectA)
				return
			}
			done := awaitOperation(t, ctx, ops, op.ID)
			require.NotNil(t, done.Error)
			require.Equal(t, int32(codes.PermissionDenied), done.Error.GetCode(), "%v", done.Error)
			require.Nil(t, done.Response)
			var stored string
			require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM kaname.projects WHERE id=$1 AND account_id=$2`, projectA.ID, logins.a).Scan(&stored))
			require.Equal(t, string(projectA.Description), stored)

			if tc.resumeAccount {
				restarted, err := start(callerA, storage, projectA.ID)
				require.NoError(t, err)
				assertSuccess(restarted.ID, projectA)
			}
			control, err := start(callerB, storage, projectB.ID)
			require.NoError(t, err)
			require.NotNil(t, control)
			assertSuccess(control.ID, projectB)
		})
	}
}

func TestOperationTarget_ProjectChangeHoldsAdmissionThroughCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const issuanceLocks = `FROM pg_catalog.pg_locks
 WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
   AND locktype='advisory' AND classid=1262569311::oid AND objsubid=2
   AND objid=(hashtext($1)::bigint & 4294967295)::oid`
	for _, order := range []string{"change_commits_first", "revocation_commits_first"} {
		t.Run(order, func(t *testing.T) {
			base, pool := catalogPool(t)
			ctx, cancel := context.WithTimeout(base, 40*time.Second)
			defer cancel()
			logins := twoOperationLogins(t, pool)
			caller := logins.presented(t, logins.first)
			storage := pg.New(pool, nil)
			target := seedProject(t, ctx, storage, logins.a, "login-held-through-commit")
			ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
			require.NoError(t, err)
			op := operationFor(t, caller, &iamv1.UpdateProjectMetadata{ProjectId: string(target.ID), AccountId: string(logins.a)})
			change, err := ops.AdmitProjectChange(caller, op)
			require.NoError(t, err)
			worker := operations.WithPrincipal(ctx, op.Principal)

			at := time.Now().UTC()
			revocation := domain.SessionRevocation{
				TokenJTI: logins.first.at.JTI, RevokedAt: at, Reason: "user-logout",
				UserID: domain.UserID(logins.first.ctx.UserID), TTLExpiresAt: at.Add(time.Hour),
			}
			revocations := pg.NewSessionRevocationRepo(pool)
			revoke := func(c context.Context, tx pgx.Tx) error {
				_, err := revocations.RevokeWithAdminTx(c, tx, revocation, "")
				return err
			}
			assertRevoked := func(want bool) {
				t.Helper()
				got, err := revocations.IsRevoked(ctx, revocation.TokenJTI)
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
			assertDescription := func(want domain.Description) {
				t.Helper()
				var got string
				require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM ONLY kaname.projects WHERE id=$1 AND account_id=$2`, target.ID, logins.a).Scan(&got))
				require.Equal(t, string(want), got)
			}
			assertPending := func() {
				t.Helper()
				got, err := ops.Get(ctx, op.ID)
				require.NoError(t, err)
				require.False(t, got.Done)
				require.Nil(t, got.Error)
				require.Nil(t, got.Response)
				assertDescription(target.Description)
			}
			assertIssuanceLock := func(pid int, mode string, granted bool) {
				t.Helper()
				var exists bool
				require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 `+issuanceLocks+`
 AND pid=$2 AND mode=$3 AND granted=$4)`, revocation.TokenJTI, pid, mode, granted).Scan(&exists))
				require.True(t, exists, "backend %d, %s, granted=%t", pid, mode, granted)
			}
			assertPending()
			assertRevoked(false)
			revokeTx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = revokeTx.Rollback(context.Background()) }()
			revokerPID := backendPID(t, ctx, revokeTx)

			if order == "revocation_commits_first" {
				require.NoError(t, revoke(ctx, revokeTx))
				assertIssuanceLock(revokerPID, "ExclusiveLock", true)
				assertRevoked(false)
				attempt := func() error {
					t.Helper()
					attemptCtx, stop := context.WithTimeout(worker, 5*time.Second)
					defer stop()
					w, err := storage.Writer(attemptCtx)
					require.NoError(t, err)
					defer func() { _ = w.Rollback(context.Background()) }()
					finish, err := change(attemptCtx, w, target.ID, logins.a)
					require.Nil(t, finish)
					return err
				}
				err = attempt()
				require.ErrorIs(t, err, iamerr.ErrAborted)
				require.Equal(t, codes.Aborted, status.Code(shared.MapRepoErr(err)))
				assertPending()
				require.NoError(t, revokeTx.Commit(ctx))
				assertRevoked(true)
				require.Equal(t, codes.PermissionDenied, status.Code(attempt()))
				assertPending()
				return
			}

			w, err := storage.Writer(worker)
			require.NoError(t, err)
			defer func() { _ = w.Rollback(context.Background()) }()
			finish, err := change(worker, w, target.ID, logins.a)
			require.NoError(t, err)
			require.NotNil(t, finish)
			var writerPID int
			require.NoError(t, pool.QueryRow(ctx, `SELECT pid `+issuanceLocks+` AND mode='ShareLock' AND granted`, revocation.TokenJTI).Scan(&writerPID))
			require.NotEqual(t, writerPID, revokerPID)
			for _, probe := range []struct{ query, id string }{
				{`SELECT id FROM ONLY kaname.human_sessions WHERE id=$1 FOR UPDATE NOWAIT`, logins.first.ctx.SessionID},
				{`SELECT id FROM ONLY kaname.accounts WHERE id=$1 FOR UPDATE NOWAIT`, string(logins.a)},
				{`SELECT account_id FROM ONLY kaname.authority_account_access_state WHERE account_id=$1 FOR UPDATE NOWAIT`, string(logins.a)},
			} {
				_, err := pool.Exec(ctx, probe.query, probe.id)
				requireAccessDefinitionSQLState(t, err, "55P03")
			}

			revokeCtx, stopRevoke := context.WithCancel(ctx)
			revokeResult := make(chan error, 1)
			go func() {
				defer close(revokeResult)
				revokeResult <- revoke(revokeCtx, revokeTx)
			}()
			defer func() {
				stopRevoke()
				<-revokeResult
			}()
			blocked := awaitBlockedBy(t, ctx, pool, writerPID, "revocation of the admitted issuance")
			require.Equal(t, revokerPID, blocked)
			assertIssuanceLock(revokerPID, "ExclusiveLock", false)

			changed := target
			changed.Description = "project change committed before issuance revocation"
			stored, err := w.ProjectsW().Update(worker, changed, []string{"description"})
			require.NoError(t, err)
			reply, err := anypb.New(&iamv1.Project{Id: string(stored.ID), AccountId: string(stored.AccountID), Description: string(stored.Description)})
			require.NoError(t, err)
			require.NoError(t, finish(worker, reply))
			assertPending()
			assertRevoked(false)
			require.True(t, stillBlockedBy(t, ctx, pool, revokerPID, writerPID))
			require.NoError(t, w.Commit(worker))
			select {
			case err := <-revokeResult:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			got, err := ops.Get(ctx, op.ID)
			require.NoError(t, err)
			require.True(t, got.Done)
			require.Nil(t, got.Error)
			require.NotNil(t, got.Response)
			var response iamv1.Project
			require.NoError(t, got.Response.UnmarshalTo(&response))
			require.Equal(t, string(target.ID), response.GetId())
			require.Equal(t, string(changed.Description), response.GetDescription())
			assertDescription(changed.Description)
			assertRevoked(false)
			require.NoError(t, revokeTx.Commit(ctx))
			assertRevoked(true)
			assertDescription(changed.Description)
		})
	}
}

// A global login keeps working in both accounts. Work accepted under the
// old membership of the target may not commit, even after an immediate resume.
func TestOperationTarget_GlobalCommandSpansMembershipPause(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	caller := logins.presented(t, logins.first)
	actor := logins.first.ctx.UserID
	storage := pg.New(pool, nil)
	ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	target := seedProject(t, ctx, storage, logins.b, "membership-worker")
	other := seedProject(t, ctx, storage, logins.a, "membership-unrelated")
	_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
    VALUES ('project',$1,'editor',$2)`, target.ID, "user:"+actor)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(pool, plans), personmarks.New(pool))
	description := domain.Description("newly authorized change")
	start := func(repo project.Repo, id domain.ProjectID) string {
		t.Helper()
		op, err := project.NewUpdateProjectUseCase(repo, ops).WithRelationStore(door, nil).Execute(caller, project.UpdateProjectInput{
			ID: id, Description: &description, UpdateMask: []string{"description"},
		})
		require.NoError(t, err)
		require.NotNil(t, op)
		return op.ID
	}
	transition := func(tag string, before int, pause bool) {
		t.Helper()
		var op string
		require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.record_membership_access(
      a.owner_user_id,sha256(convert_to($3,'UTF8')),$3,i.membership_id,i.account_id,i.user_id,
      i.generation,$4,$5,CASE WHEN $5 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)
     FROM kaname_history.membership_instances i JOIN kaname.accounts a ON a.id=i.account_id
     WHERE i.account_id=$1 AND i.user_id=$2`, logins.b, actor, tag, before, pause).Scan(&op))
		require.Equal(t, tag, op)
	}
	barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
	release := sync.OnceFunc(func() { close(barrier.resume) })
	defer release()
	pending := start(barrier, target.ID)
	select {
	case <-barrier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never reached the writer")
	}
	transition("pause", 0, true)
	// The package-wide queue deliberately contains a paused command.
	// Wait for this independent receipt, then drain both after release.
	otherID := start(storage, other.ID)
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		unaffected, err := ops.Get(ctx, otherID)
		require.NoError(collect, err)
		require.NotNil(collect, unaffected)
		require.True(collect, unaffected.Done)
		require.Nil(collect, unaffected.Error)
		require.NotNil(collect, unaffected.Response)
	}, 5*time.Second, 10*time.Millisecond)
	transition("resume", 1, false)
	release()
	result := awaitOperation(t, ctx, ops, pending)
	require.Equal(t, int32(codes.PermissionDenied), result.Error.GetCode())
	require.Nil(t, result.Response)
	var stored string
	require.NoError(t, pool.QueryRow(ctx, "SELECT description FROM kaname.projects WHERE id=$1", target.ID).Scan(&stored))
	require.Equal(t, string(target.Description), stored)
	fresh := awaitOperation(t, ctx, ops, start(storage, target.ID))
	require.Nil(t, fresh.Error)
	require.NotNil(t, fresh.Response)
}
