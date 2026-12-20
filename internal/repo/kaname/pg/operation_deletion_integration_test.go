// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/refusaldomain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func readDeletionRefusal(t *testing.T, l operationLogins, reader operations.Repo) func(string) *rpcstatus.Status {
	t.Helper()
	return readOperationRefusal(t, l, reader, codes.FailedPrecondition)
}
func readOperationRefusal(t *testing.T, l operationLogins, reader operations.Repo, code codes.Code) func(string) *rpcstatus.Status {
	t.Helper()
	conn, front := operationWireReader(t, l, reader, nil)
	client := operationpb.NewOperationServiceClient(conn)
	return func(id string) *rpcstatus.Status {
		t.Helper()
		bearer := "Bearer " + l.first.at.Token
		gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", bearer))
		response, err := client.Get(gc, &operationpb.GetOperationRequest{OperationId: id})
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+id, nil)
		request.Header.Set("Authorization", bearer)
		front.ServeHTTP(rec, request)
		require.Equal(t, 200, rec.Code)
		// ErrorInfo embeds a map inside Any. Its wire order is unspecified.
		encoded, err := protojson.Marshal(response)
		require.NoError(t, err)
		var body operationpb.Operation
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &body))
		rest, err := protojson.Marshal(&body)
		require.NoError(t, err)
		require.JSONEq(t, string(encoded), string(rest))
		require.True(t, response.Done)
		require.Empty(t, response.Description)
		require.Nil(t, response.GetMetadata())
		require.Equal(t, int32(code), response.GetError().GetCode())
		return response.GetError()
	}
}

func checkHoldDetail(t *testing.T, got *rpcstatus.Status, holder string) {
	t.Helper()
	if holder == "" {
		require.Empty(t, got.GetMessage())
		require.Empty(t, got.GetDetails())
		return
	}
	require.Contains(t, got.Message, holder)
	require.Len(t, got.Details, 1)
	var reason errdetails.ErrorInfo
	require.NoError(t, got.Details[0].UnmarshalTo(&reason))
	require.Equal(t, "REFERENCE_IN_USE", reason.Reason)
	require.Equal(t, holder, reason.Metadata["resource_id"])
}

func TestOperationTarget_DeletionHoldUsesCurrentRightsAndInstance(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	require.NoError(t, refusaldomain.Declare(refusaldomain.ProductSuffix))
	l := twoOperationLogins(t, pool)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	const id = "prj00000000000000031"
	insert := func(pid string) {
		t.Helper()
		_, err := pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,$3)`, pid, string(l.a), "project"+pid)
		require.NoError(t, err)
	}
	insert(id)
	remove := account.NewDeleteAccountUseCase(pg.New(pool, nil), repo)
	blocked := func() string {
		t.Helper()
		op, err := remove.Execute(l.presented(t, l.first), l.a)
		require.NoError(t, err)
		done := awaitOperation(t, ctx, repo, op.ID)
		require.Equal(t, int32(codes.FailedPrecondition), done.Error.GetCode(), "%v", done.Error)
		require.Contains(t, done.Error.Message, id)
		var stored bool
		require.NoError(t, pool.QueryRow(ctx, "SELECT deletion_hold IS NOT NULL FROM kaname.operation_admissions WHERE operation_id=$1", op.ID).Scan(&stored))
		require.True(t, stored)
		return op.ID
	}
	op := blocked()
	var parent, child atomic.Bool
	reader := func(_ context.Context, ref domain.ResourceRef) (proto.Message, error) {
		switch {
		case parent.Load() && ref.Type == "iam.account" && ref.ID == string(l.a):
			return &iamv1.Account{Id: ref.ID, OwnerUserId: l.first.ctx.UserID}, nil
		case child.Load() && ref.Type == "iam.project" && ref.ID == id:
			return &iamv1.Project{Id: id, AccountId: string(l.a)}, nil
		default:
			return nil, errors.New("resource unavailable")
		}
	}
	get := readDeletionRefusal(t, l, repo.PublicResultReads(reader))
	checkHoldDetail(t, get(op), "")
	parent.Store(true)
	checkHoldDetail(t, get(op), "")
	child.Store(true)
	checkHoldDetail(t, get(op), id)
	parent.Store(false)
	checkHoldDetail(t, get(op), "")
	parent.Store(true)
	child.Store(false)
	checkHoldDetail(t, get(op), "")
	child.Store(true)
	checkHoldDetail(t, get(op), id)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	checkHoldDetail(t, get(op), "")
	c := l.presented(t, l.first)
	empty := operationFor(t, c, &iamv1.DeleteAccountMetadata{AccountId: string(l.a)})
	require.NoError(t, repo.Create(c, empty))
	_, observed := repo.ObserveDeletion(c, empty.ID, func(work context.Context) (*anypb.Any, error) {
		return nil, shared.MapRepoErr(pg.RefusalReadForTest(work, pg.New(pool, nil), iamerr.HoldProjects, string(l.a), false))
	})
	require.Error(t, observed)
	require.NoError(t, repo.MarkError(ctx, empty.ID, status.Convert(observed).Proto()))
	require.Contains(t, get(empty.ID).Message, "retry the deletion")
	insert(id)
	checkHoldDetail(t, get(empty.ID), "")
	checkHoldDetail(t, get(op), "")
	fresh := blocked()
	checkHoldDetail(t, get(fresh), id)
	_, err = pool.Exec(ctx, "UPDATE kaname.operations SET error_message='private cause' WHERE id=$1", fresh)
	require.NoError(t, err)
	checkHoldDetail(t, get(fresh), "")
	insert("prj00000000000000032")
	checkHoldDetail(t, get(blocked()), "")
}

func TestOperationTarget_DeletionHoldOnlySelfRelationships(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	require.NoError(t, refusaldomain.Declare(refusaldomain.ProductSuffix))
	l := operationLoginsWithScope(t, pool, true)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	person := domain.UserID(l.first.ctx.UserID)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	storage := pg.New(pool, nil)
	remove := user.NewDeleteUserUseCase(storage, repo)
	get := readDeletionRefusal(t, l, repo.PublicReads())
	blocked := func(who domain.UserID, holder string) string {
		t.Helper()
		op, err := remove.Execute(l.presented(t, l.first), who)
		require.NoError(t, err)
		done := awaitOperation(t, ctx, repo, op.ID)
		require.Equal(t, int32(codes.FailedPrecondition), done.Error.GetCode(), "%v", done.Error)
		require.Contains(t, done.Error.Message, holder)
		return op.ID
	}
	var other string
	require.NoError(t, pool.QueryRow(ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", string(l.b)).Scan(&other))
	checkHoldDetail(t, get(blocked(domain.UserID(other), string(l.b))), "")
	owned := blocked(person, string(l.a))
	checkHoldDetail(t, get(owned), string(l.a))
	_, err = pool.Exec(ctx, "UPDATE kaname.accounts SET owner_user_id=$2 WHERE id=$1", string(l.a), other)
	require.NoError(t, err)
	checkHoldDetail(t, get(owned), "")
	e := &removalEnv{pool: pool, repo: storage, ops: repo}
	grant := string(e.grantOn(t, "account", string(l.b), person))
	binding := blocked(person, grant)
	checkHoldDetail(t, get(binding), grant)
	// The same failure reached through the database constraint must
	// produce the same public status as the ordinary guard.
	simulate := func(observe func(context.Context) error) string {
		t.Helper()
		c := l.presented(t, l.first)
		op := operationFor(t, c, &iamv1.DeleteUserMetadata{UserId: string(person)})
		require.NoError(t, repo.Create(c, op))
		_, err := repo.ObserveDeletion(c, op.ID, func(work context.Context) (*anypb.Any, error) {
			return nil, shared.MapRepoErr(observe(work))
		})
		require.Error(t, err)
		require.NoError(t, repo.MarkError(ctx, op.ID, status.Convert(err).Proto()))
		return op.ID
	}
	native := simulate(func(work context.Context) error {
		backend, refusal, cleanup := pg.UserDeleteSchemaRefusalForTest(work, storage, person)
		require.NoError(t, cleanup)
		require.NotNil(t, backend)
		require.Equal(t, "23503", backend.Code)
		return refusal
	})
	checkHoldDetail(t, get(native), grant)
	require.Equal(t, get(binding).Message, get(native).Message)
	_, err = pool.Exec(ctx, "UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=now(),revoked_by_user_id=$2 WHERE id=$1", grant, other)
	require.NoError(t, err)
	checkHoldDetail(t, get(binding), "")
	checkHoldDetail(t, get(native), "")
	group := ids.NewID(domain.PrefixGroup)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.groups(id,account_id,name) VALUES($1,$2,'test-oh')`, group, string(l.b))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id) VALUES($1,'user',$2)`, group, string(person))
	require.NoError(t, err)
	membership := blocked(person, group)
	checkHoldDetail(t, get(membership), group)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.group_members WHERE group_id=$1", group)
	require.NoError(t, err)
	checkHoldDetail(t, get(membership), "")
	// An unavailable lookup is not evidence that the last member left.
	retry := func(unavailable bool) string {
		t.Helper()
		return simulate(func(work context.Context) error {
			return pg.RefusalReadForTest(work, storage, iamerr.HoldGroupMembership, string(person), unavailable)
		})
	}
	checkHoldDetail(t, get(retry(true)), "")
	empty := retry(false)
	zero := get(empty)
	require.Contains(t, zero.Message, "nothing holds it now, retry the deletion")
	require.Len(t, zero.Details, 1)
	var reason errdetails.ErrorInfo
	require.NoError(t, zero.Details[0].UnmarshalTo(&reason))
	require.Equal(t, "REFERENCE_IN_USE", reason.Reason)
	require.Empty(t, reason.Metadata)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id) VALUES($1,'user',$2)`, group, string(person))
	require.NoError(t, err)
	checkHoldDetail(t, get(empty), "")
}

func TestOperationTarget_DeletionHoldOtherAccountChildren(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	require.NoError(t, refusaldomain.Declare(refusaldomain.ProductSuffix))
	l := twoOperationLogins(t, pool)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	remove := account.NewDeleteAccountUseCase(pg.New(pool, nil), repo)
	for _, tc := range []struct {
		kind, prefix, insert, remove string
		result                       func(string) proto.Message
	}{
		{"iam.serviceAccount", domain.PrefixServiceAccount, `INSERT INTO kaname.service_accounts(id,account_id,name) VALUES($1,$2,'test-oh')`,
			"DELETE FROM kaname.service_accounts WHERE id=$1", func(id string) proto.Message { return &iamv1.ServiceAccount{Id: id} }},
		{"iam.group", domain.PrefixGroup, `INSERT INTO kaname.groups(id,account_id,name) VALUES($1,$2,'test-oh')`,
			"DELETE FROM kaname.groups WHERE id=$1", func(id string) proto.Message { return &iamv1.Group{Id: id} }},
		{"iam.role", domain.PrefixRole, `INSERT INTO kaname.roles(id,account_id,name,description,permissions) VALUES($1,$2,'test_oh','private','["iam.users.*.read"]'::jsonb)`,
			"DELETE FROM kaname.roles WHERE id=$1", func(id string) proto.Message { return &iamv1.Role{Id: id} }},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			id := ids.NewID(tc.prefix)
			_, err := pool.Exec(ctx, tc.insert, id, string(l.a))
			require.NoError(t, err)
			op, err := remove.Execute(l.presented(t, l.first), l.a)
			require.NoError(t, err)
			done := awaitOperation(t, ctx, repo, op.ID)
			require.Contains(t, done.Error.GetMessage(), id)
			get := readDeletionRefusal(t, l, repo.PublicResultReads(func(_ context.Context, ref domain.ResourceRef) (proto.Message, error) {
				if ref.Type == "iam.account" && ref.ID == string(l.a) {
					return &iamv1.Account{Id: ref.ID}, nil
				}
				if ref.Type == tc.kind && ref.ID == id {
					return tc.result(id), nil
				}
				return nil, errors.New("resource unavailable")
			}))
			checkHoldDetail(t, get(op.ID), id)
			_, err = pool.Exec(ctx, tc.remove, id)
			require.NoError(t, err)
			checkHoldDetail(t, get(op.ID), "")
		})
	}
}
