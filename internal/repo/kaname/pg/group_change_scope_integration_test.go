// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	group "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestGroupChangeRechecksAdmittedLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, command := range []string{"update", "delete"} {
		t.Run(command, func(t *testing.T) {
			ctx, pool := catalogPool(t)
			logins := twoOperationLogins(t, pool)
			callerA, callerB := logins.presented(t, logins.first), logins.presented(t, logins.second)
			storage := pg.New(pool, nil)
			a := seedGroup(t, ctx, storage, logins.a, "group-write-login-a")
			b := seedGroup(t, ctx, storage, logins.b, "group-write-login-b")
			_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('iam_group',$1,$3,$4),('iam_group',$2,$3,$4)`, a.ID, b.ID, "v_"+command, "user:"+logins.first.ctx.UserID)
			require.NoError(t, err)
			ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
			require.NoError(t, err)
			plans, err := authzmodel.Shared()
			require.NoError(t, err)
			primary := pg.NewPrimaryAccountDecisions(pool, plans)
			door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: primary, ObjectDecisions: primary})
			require.NoError(t, err)
			gate := door.Unary()
			const description = "group changed by the admitted login"
			start := func(ctx context.Context, repo group.Repo, id domain.GroupID) (*operationpb.Operation, error) {
				h := group.NewHandler(nil, group.NewUpdateGroupUseCase(repo, ops), group.NewDeleteGroupUseCase(repo, ops), nil, nil, nil, nil, nil)
				var result any
				var err error
				if command == "delete" {
					result, err = gate(ctx, &iamv1.DeleteGroupRequest{GroupId: string(id)}, &grpc.UnaryServerInfo{FullMethod: iamv1.GroupService_Delete_FullMethodName},
						func(ctx context.Context, req any) (any, error) { return h.Delete(ctx, req.(*iamv1.DeleteGroupRequest)) })
				} else {
					req := &iamv1.UpdateGroupRequest{GroupId: string(id), Description: description, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}}}
					result, err = gate(ctx, req, &grpc.UnaryServerInfo{FullMethod: iamv1.GroupService_Update_FullMethodName},
						func(ctx context.Context, req any) (any, error) { return h.Update(ctx, req.(*iamv1.UpdateGroupRequest)) })
				}
				if err != nil {
					return nil, err
				}
				return result.(*operationpb.Operation), nil
			}
			_, err = start(callerA, storage, b.ID)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "the same user may not act from the other account login")

			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			defer release()
			pending, err := start(callerA, barrier, a.ID)
			require.NoError(t, err)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("worker never reached the writer")
			}
			stored, err := ops.Get(ctx, pending.GetId())
			require.NoError(t, err)
			require.False(t, stored.Done)
			w, err := pg.NewHumanSessionRepo(pool).Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = w.Rollback(ctx) }()
			ended, err := w.EndSession(ctx, domain.HumanSessionID(logins.first.ctx.SessionID), time.Now().UTC(), domain.RevokeReasonLogout)
			require.NoError(t, err)
			require.True(t, ended)
			require.NoError(t, w.Commit(ctx))
			release()

			done := awaitOperation(t, ctx, ops, pending.GetId())
			require.NotNil(t, done.Error)
			require.Equal(t, int32(codes.PermissionDenied), done.Error.GetCode(), "%v", done.Error)
			require.Nil(t, done.Response)
			var unchanged string
			require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM ONLY kaname.groups WHERE id=$1`, a.ID).Scan(&unchanged))
			require.Equal(t, string(a.Description), unchanged)

			control, err := start(callerB, storage, b.ID)
			require.NoError(t, err)
			done = awaitOperation(t, ctx, ops, control.GetId())
			require.Nil(t, done.Error)
			require.NotNil(t, done.Response)
			if command == "delete" {
				require.True(t, done.Response.MessageIs(&emptypb.Empty{}))
				var exists bool
				require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.groups WHERE id=$1)`, b.ID).Scan(&exists))
				require.False(t, exists)
				return
			}
			var result iamv1.Group
			require.NoError(t, done.Response.UnmarshalTo(&result))
			require.Equal(t, string(b.ID), result.GetId())
			require.Equal(t, description, result.GetDescription())
			var changed string
			require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM ONLY kaname.groups WHERE id=$1`, b.ID).Scan(&changed))
			require.Equal(t, description, changed)
		})
	}
}
