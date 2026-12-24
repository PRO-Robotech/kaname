// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestServiceAccountChangeRechecksAdmittedLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, verb := range []string{"update", "delete"} {
		t.Run(verb, func(t *testing.T) {
			ctx, pool := catalogPool(t)
			logins := twoOperationLogins(t, pool)
			callerA, callerB := logins.presented(t, logins.first), logins.presented(t, logins.second)
			storage := pg.New(pool, nil)
			ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
			require.NoError(t, err)
			saA := seedSA(t, ctx, storage, logins.a, "login-sa-a")
			saB := seedSA(t, ctx, storage, logins.b, "login-sa-b")
			plans, err := authzmodel.Shared()
			require.NoError(t, err)
			asker := relverdict.NewPreparedAsker(pool, plans)
			subject := "user:" + logins.first.ctx.UserID
			for _, target := range []domain.ServiceAccount{saA, saB} {
				_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES('iam_service_account',$1,$2,$3)`, target.ID, "v_"+verb, subject)
				require.NoError(t, err)
				allowed, err := asker.Allowed(ctx, subject, "iam_service_account", string(target.ID), "v_"+verb, nil)
				require.NoError(t, err)
				require.True(t, allowed)
			}
			description := domain.Description("changed by the admitted session")
			start := func(ctx context.Context, repo saapp.Repo, id domain.ServiceAccountID) (*operations.Operation, error) {
				if verb == "delete" {
					return saapp.NewDeleteServiceAccountUseCase(repo, ops).Execute(ctx, id)
				}
				return saapp.NewUpdateServiceAccountUseCase(repo, ops).Execute(ctx, saapp.UpdateServiceAccountInput{
					ID: id, Description: &description, UpdateMask: []string{"description"},
				})
			}
			outOfScope, err := start(callerA, storage, saB.ID)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Nil(t, outOfScope)

			barrier := &pausedProjectWriter{Repository: storage, entered: make(chan struct{}), resume: make(chan struct{})}
			release := sync.OnceFunc(func() { close(barrier.resume) })
			defer release()
			op, err := start(callerA, barrier, saA.ID)
			require.NoError(t, err)
			require.NotNil(t, op)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("worker did not reach the writer after admission")
			}
			w, err := pg.NewHumanSessionRepo(pool).Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = w.Rollback(ctx) }()
			ended, err := w.EndSession(ctx, domain.HumanSessionID(logins.first.ctx.SessionID), time.Now().UTC(), domain.RevokeReasonLogout)
			require.NoError(t, err)
			require.True(t, ended)
			require.NoError(t, w.Commit(ctx))
			release()

			denied := awaitOperation(t, ctx, ops, op.ID)
			require.NotNil(t, denied.Error)
			require.EqualValues(t, codes.PermissionDenied, denied.Error.Code)
			require.Nil(t, denied.Response)
			var stored string
			require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM kaname.service_accounts WHERE id=$1 AND account_id=$2`,
				saA.ID, saA.AccountID).Scan(&stored))
			require.Equal(t, string(saA.Description), stored)

			control, err := start(callerB, storage, saB.ID)
			require.NoError(t, err)
			require.NotNil(t, control)
			done := awaitOperation(t, ctx, ops, control.ID)
			require.Nil(t, done.Error)
			require.NotNil(t, done.Response)
			if verb == "delete" {
				require.True(t, done.Response.MessageIs(&emptypb.Empty{}))
				var exists bool
				require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.service_accounts WHERE id=$1)`, saB.ID).Scan(&exists))
				require.False(t, exists)
				return
			}
			var response iamv1.ServiceAccount
			require.NoError(t, done.Response.UnmarshalTo(&response))
			require.Equal(t, string(saB.ID), response.GetId())
			require.Equal(t, string(description), response.GetDescription())
			require.NoError(t, pool.QueryRow(ctx, `SELECT description FROM kaname.service_accounts WHERE id=$1 AND account_id=$2`,
				saB.ID, saB.AccountID).Scan(&stored))
			require.Equal(t, string(description), stored)
		})
	}
}
