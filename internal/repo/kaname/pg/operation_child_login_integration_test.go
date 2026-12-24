// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// Exercise the common receipt inside each SQL writer. All six commands
// are admitted before the first session ends. Only the worker's server
// attachment and principal survive detachment.
func TestOperationTarget_ChildCreationUsesAdmittedSession(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	storage := pg.New(pool, nil)
	ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	var workers []func(*testing.T)
	for _, login := range []struct {
		scene   codeScene
		account domain.AccountID
	}{{l.first, l.a}, {l.second, l.b}} {
		caller := l.presented(t, login.scene)
		aid := login.account
		for _, kind := range []string{"project", "group", "serviceAccount"} {
			var id string
			var meta proto.Message
			var apply func(context.Context, kaname.Writer) error
			switch kind {
			case "project":
				id = ids.NewID(domain.PrefixProject)
				meta = &iamv1.CreateProjectMetadata{ProjectId: id, AccountId: string(aid)}
				apply = func(c context.Context, w kaname.Writer) error {
					_, e := w.ProjectsW().Insert(c, domain.Project{ID: domain.ProjectID(id), AccountID: aid, Name: "child-login"})
					return e
				}
			case "group":
				id = ids.NewID(domain.PrefixGroup)
				meta = &iamv1.CreateGroupMetadata{GroupId: id, AccountId: string(aid)}
				apply = func(c context.Context, w kaname.Writer) error {
					_, e := w.GroupsW().Insert(c, domain.Group{ID: domain.GroupID(id), AccountID: aid, Name: "child-login"})
					return e
				}
			case "serviceAccount":
				id = ids.NewID(domain.PrefixServiceAccount)
				meta = &iamv1.CreateServiceAccountMetadata{ServiceAccountId: id, AccountId: string(aid)}
				apply = func(c context.Context, w kaname.Writer) error {
					_, e := w.ServiceAccountsW().Insert(c, domain.ServiceAccount{ID: domain.ServiceAccountID(id), AccountID: aid, Name: "child-login"})
					return e
				}
			}
			op := operationFor(t, caller, meta)
			attach, e := shared.AdmitResourceCreation(caller, ops, op)
			require.NoError(t, e)
			work := attach(operations.WithPrincipal(context.Background(), op.Principal))
			workers = append(workers, func(t *testing.T) {
				t.Run(kind+map[bool]string{true: "-ended", false: "-independent"}[aid == l.a], func(t *testing.T) {
					w, e := storage.Writer(work)
					require.NoError(t, e)
					defer func() { _ = w.Rollback(work) }()
					e = apply(work, w)
					if aid == l.a {
						require.ErrorIs(t, e, iamerr.ErrPermissionDenied)
						require.NoError(t, w.Rollback(work))
					} else {
						require.NoError(t, e)
						require.NoError(t, w.Commit(work))
					}
					var bound, exists, pending bool
					require.NoError(t, pool.QueryRow(ctx, `SELECT a.target_generation IS NOT NULL,
       EXISTS(SELECT FROM kaname.operation_live_target(a.target_type,a.target_id)),
       a.write_proof IS NOT NULL FROM ONLY kaname.operation_admissions a WHERE operation_id=$1`, op.ID).Scan(&bound, &exists, &pending))
					require.Equal(t, aid == l.b, bound)
					require.Equal(t, aid == l.b, exists)
					require.Equal(t, aid == l.a, pending)
				})
			})
		}
	}
	w, err := pg.NewHumanSessionRepo(pool).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	ended, err := w.EndSession(ctx, domain.HumanSessionID(l.first.ctx.SessionID), time.Now().UTC(), domain.RevokeReasonLogout)
	require.NoError(t, err)
	require.True(t, ended)
	require.NoError(t, w.Commit(ctx))
	for _, worker := range workers {
		worker(t)
	}
}

func TestOperationTarget_ChildCreationRechecksBeforeCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	storage := pg.New(pool, nil)
	ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	id := ids.NewID(domain.PrefixProject)
	s := hsSession(domain.UserID(l.first.ctx.UserID), ceremonyPad("ccend"), time.Now().UTC().Add(-time.Minute))
	s.OperationScope = domain.OperationScope{Global: true}
	s.ExpiresAt = time.Now().UTC().Add(4 * time.Second)
	caller := edgecredential.From(forwardCreationSession(t, ctx, pool, s, "1"))
	op := operationFor(t, caller, &iamv1.CreateProjectMetadata{ProjectId: id, AccountId: string(l.a)})
	attach, err := shared.AdmitResourceCreation(caller, ops, op)
	require.NoError(t, err)
	work := attach(operations.WithPrincipal(context.Background(), op.Principal))
	w, err := storage.Writer(work)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(work) }()
	_, err = w.ProjectsW().Insert(work, domain.Project{ID: domain.ProjectID(id), AccountID: l.a, Name: "expires-at-commit"})
	require.NoError(t, err)
	require.NoError(t, w.EmitAuditEvent(work, service.AuditEvent{
		EventType: "iam.project.created", TenantAccountID: string(l.a),
		Payload: map[string]any{"resource_id": id, "resource_type": "project", "actor": string(s.UserID), "account_id": string(l.a), "name": "expires-at-commit"},
	}))
	require.NoError(t, w.EmitReconcileEvent(work, shared.ReconcileEventUpsert, "iam.project", id))
	// No concurrent mutation of the login is needed. Its original expiry
	// alone must prevent publication, even after the receipt was consumed.
	var live bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, s.ExpiresAt).Scan(&live))
	require.True(t, live)
	time.Sleep(time.Until(s.ExpiresAt) + 50*time.Millisecond)
	require.ErrorIs(t, w.Commit(work), iamerr.ErrPermissionDenied)
	var pending bool
	var changes int
	require.NoError(t, pool.QueryRow(ctx, `SELECT a.write_proof IS NOT NULL AND a.target_generation IS NULL,
	  (SELECT count(*) FROM ONLY kaname.projects WHERE id=$2)
	 +(SELECT count(*) FROM ONLY kaname.operation_live_instances WHERE object_type='iam.project' AND object_id=$2)
	 +(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'resource_id'=$2)
	 +(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_id=$2)
	 FROM ONLY kaname.operation_admissions a WHERE operation_id=$1`, op.ID, id).Scan(&pending, &changes))
	require.True(t, pending)
	require.Zero(t, changes)
}

func TestOperationTarget_ChildCreationRechecksQueuedCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, mode := range []string{"revoked_issuance", "account_resumed", "sibling_ended"} {
		t.Run(mode, func(t *testing.T) {
			ctx, pool := catalogPool(t)
			l := operationLoginsWithScope(t, pool, true)
			storage := pg.New(pool, nil)
			ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
			require.NoError(t, err)
			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			defer release()
			caller := l.presented(t, l.first)
			pending, err := project.NewCreateProjectUseCase(barrier, ops).Execute(caller, domain.Project{AccountID: l.a, Name: "queued-create"})
			require.NoError(t, err)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("worker never reached the writer")
			}
			switch mode {
			case "account_resumed":
				for _, suspended := range []bool{true, false} {
					tag, e := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
						  WHERE account_id=$1 AND suspended<>$2`, l.a, suspended)
					require.NoError(t, e)
					require.EqualValues(t, 1, tag.RowsAffected())
				}
			case "sibling_ended":
				n, e := l.rig.ceremony.RevokeFamily(ctx, l.second.ctx.FamilyID, domain.FamilyRevokedByClientRevocation)
				require.NoError(t, e)
				require.EqualValues(t, 1, n)
			case "revoked_issuance":
				now := time.Now().UTC()
				require.NoError(t, pg.NewSessionRevocationsAdapter(pool).Revoke(ctx, domain.SessionRevocation{
					TokenJTI: l.first.at.JTI, RevokedAt: now, Reason: "user-logout",
					UserID: domain.UserID(l.first.ctx.UserID), TTLExpiresAt: now.Add(time.Hour),
				}, ""))
			}
			release()
			result := awaitOperation(t, ctx, ops, pending.ID)
			var metadata iamv1.CreateProjectMetadata
			require.NoError(t, pending.Metadata.UnmarshalTo(&metadata))
			var committed bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.projects WHERE id=$1)`,
				metadata.ProjectId).Scan(&committed))
			if mode == "sibling_ended" {
				require.True(t, committed)
				require.Nil(t, result.Error)
				var response iamv1.Project
				require.NoError(t, result.Response.UnmarshalTo(&response))
				require.Equal(t, metadata.ProjectId, response.Id)
				require.Equal(t, string(l.a), response.AccountId)
				return
			}
			require.False(t, committed)
			require.Equal(t, int32(codes.PermissionDenied), result.Error.GetCode())
			require.Nil(t, result.Response)
			if mode == "account_resumed" {
				fresh, e := project.NewCreateProjectUseCase(storage, ops).Execute(caller, domain.Project{AccountID: l.a, Name: "queued-create"})
				require.NoError(t, e)
				require.Nil(t, awaitOperation(t, ctx, ops, fresh.ID).Error)
			}
		})
	}
}

func TestOperationTarget_ChildCreationOrdersIssuanceRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, order := range []string{"revocation_first", "creation_first"} {
		t.Run(order, func(t *testing.T) {
			base, pool := catalogPool(t)
			ctx, cancel := context.WithTimeout(base, 35*time.Second)
			defer cancel()
			l := twoOperationLogins(t, pool)
			caller := l.presented(t, l.first)
			storage := pg.New(pool, nil)
			ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
			require.NoError(t, err)
			projectID := ids.NewID(domain.PrefixProject)
			op := operationFor(t, caller, &iamv1.CreateProjectMetadata{ProjectId: projectID, AccountId: string(l.a)})
			attach, err := shared.AdmitResourceCreation(caller, ops, op)
			require.NoError(t, err)
			work := attach(operations.WithPrincipal(ctx, op.Principal))
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(context.Background()) }()
			revokerPID := backendPID(t, ctx, tx)
			revoke := func(c context.Context) error {
				at := time.Now().UTC()
				_, e := pg.NewSessionRevocationRepo(pool).RevokeWithAdminTx(c, tx, domain.SessionRevocation{
					TokenJTI: l.first.at.JTI, RevokedAt: at, Reason: "user-logout",
					UserID: domain.UserID(l.first.ctx.UserID), TTLExpiresAt: at.Add(time.Hour),
				}, "")
				return e
			}
			insert := func(w kaname.Writer) error {
				_, e := w.ProjectsW().Insert(work, domain.Project{ID: domain.ProjectID(projectID), AccountID: l.a, Name: "ordered-create"})
				return e
			}
			if order == "revocation_first" {
				require.NoError(t, revoke(ctx))
				attempt := func() error {
					t.Helper()
					w, e := storage.Writer(work)
					require.NoError(t, e)
					defer func() { _ = w.Rollback(context.Background()) }()
					return insert(w)
				}
				require.ErrorIs(t, attempt(), iamerr.ErrAborted)
				require.NoError(t, tx.Commit(ctx))
				require.ErrorIs(t, attempt(), iamerr.ErrPermissionDenied)
			} else {
				w, e := storage.Writer(work)
				require.NoError(t, e)
				defer func() { _ = w.Rollback(context.Background()) }()
				require.NoError(t, insert(w))
				var writerPID int
				require.NoError(t, pool.QueryRow(ctx, `SELECT pid FROM pg_catalog.pg_locks
				 WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
				   AND locktype='advisory' AND classid=1262569311::oid AND objsubid=2
				   AND objid=(hashtext($1)::bigint & 4294967295)::oid AND mode='ShareLock' AND granted`,
					l.first.at.JTI).Scan(&writerPID))
				c, stop := context.WithCancel(ctx)
				result := make(chan error, 1)
				go func() { defer close(result); result <- revoke(c) }()
				defer func() { stop(); <-result }()
				require.Equal(t, revokerPID, awaitBlockedBy(t, ctx, pool, writerPID, "creation holds the admitted issuance"))
				require.NoError(t, w.Commit(work))
				require.NoError(t, <-result)
				require.NoError(t, tx.Commit(ctx))
			}
			var created, bound bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.projects WHERE id=$1),
				target_generation IS NOT NULL AND write_proof IS NULL FROM ONLY kaname.operation_admissions
				WHERE operation_id=$2`, projectID, op.ID).Scan(&created, &bound))
			require.Equal(t, order == "creation_first", created)
			require.Equal(t, created, bound)
		})
	}
}
