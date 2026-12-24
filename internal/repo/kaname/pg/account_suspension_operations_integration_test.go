// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// A previously authorized caller retains the same credential and the same
// object grants throughout the two transitions. Only account A changes.
func TestAccountSuspensionEarlierOperations(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := operationLoginsWithScope(t, pool, true)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	actor := l.presented(t, l.first)
	a, b := string(l.a), string(l.b)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	read := func(_ context.Context, target domain.ResourceRef) (proto.Message, error) {
		return &iamv1.Account{Id: target.ID, Name: "test-account"}, nil
	}
	client := shared.PublicOperationHandler(repo.PublicResultReads(read))
	tick := time.Now().UTC().Add(-time.Hour)
	add := func(id string, complete bool) string {
		t.Helper()
		op := operationFor(t, actor, &iamv1.UpdateAccountMetadata{AccountId: id})
		tick = tick.Add(time.Second)
		op.CreatedAt, op.ModifiedAt = tick, tick
		require.NoError(t, repo.Create(actor, op))
		if complete {
			row, err := read(ctx, domain.ResourceRef{Type: "iam.account", ID: id})
			require.NoError(t, err)
			encoded, err := anypb.New(row)
			require.NoError(t, err)
			require.NoError(t, repo.MarkDone(ctx, op.ID, encoded))
		}
		return op.ID
	}
	b0 := add(b, true)
	a0 := add(a, true)
	b1 := add(b, false)
	a1 := add(a, false)
	// This operation belongs to the identity, even when its home is A.
	global := operationFor(t, actor, &iamv1.UpdateUserMetadata{UserId: l.first.ctx.UserID})
	require.NoError(t, repo.Create(actor, global))
	get := func(t *testing.T, id string, want codes.Code) {
		t.Helper()
		op, err := client.Get(actor, &operationpb.GetOperationRequest{OperationId: id})
		require.Equal(t, want, status.Code(err))
		if want != codes.OK {
			require.Nil(t, op)
			return
		}
		require.Equal(t, id, op.GetId())
		if id == a0 || id == b0 {
			require.True(t, op.GetResponse().MessageIs(&iamv1.Account{}))
		}
	}
	transition := func(value bool, rev int64) {
		t.Helper()
		tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1 WHERE account_id=$1 AND revision=$3`, a, value, rev)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	history := shared.NewResourceOperationsUseCase(repo, "iam.account", &operationListCheck{})
	view := func(t *testing.T, id string, all bool, token string, want codes.Code) string {
		t.Helper()
		rows, next, err := shared.ScopedOperationPage(actor, history, id, all, 1, token)
		require.Equal(t, want, status.Code(err))
		if want == codes.OK {
			require.Len(t, rows, 1)
		} else {
			require.Empty(t, rows)
			require.Empty(t, next)
		}
		return next
	}
	operator := historyMaintenance(t, pool, a)
	issueObservation(t, operator, observerProposal(t, operator, "iam.account", a, l.first.ctx.UserID))
	cluster := func(t *testing.T, token string, want ...string) {
		t.Helper()
		var got []string
		f := operations.ListFilter{PageSize: 1, PageToken: token}
		for {
			rows, next, err := repo.List(actor, f)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			got = append(got, rows[0].ID)
			require.LessOrEqual(t, len(got), len(want))
			if next == "" {
				break
			}
			f.PageToken = next
		}
		require.ElementsMatch(t, want, got)
	}
	get(t, a0, codes.OK)
	get(t, b0, codes.OK)
	cluster(t, "", a0, a1, b0, b1, global.ID)
	own := view(t, a, false, "", codes.OK)
	all := view(t, a, true, "", codes.OK)
	peer := view(t, b, false, "", codes.OK)
	require.NotEmpty(t, peer)
	clusterHead, clusterToken, err := repo.List(actor, operations.ListFilter{PageSize: 1})
	require.NoError(t, err)
	require.Len(t, clusterHead, 1)
	require.Equal(t, global.ID, clusterHead[0].ID)
	require.NotEmpty(t, clusterToken)
	_, accountToken, err := repo.List(actor, operations.ListFilter{AccountID: a, PageSize: 1})
	require.NoError(t, err)
	require.NotEmpty(t, accountToken)
	require.NotEmpty(t, own)
	require.NotEmpty(t, all)
	transition(true, 0)
	t.Run("old-result", func(t *testing.T) { get(t, a0, codes.NotFound) })
	t.Run("old-cursors", func(t *testing.T) {
		view(t, a, false, own, codes.PermissionDenied)
		view(t, a, true, all, codes.PermissionDenied)
	})
	t.Run("account-feed", func(t *testing.T) {
		rows, _, err := repo.List(actor, operations.ListFilter{AccountID: a})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Empty(t, rows)
	})
	t.Run("cluster-pages", func(t *testing.T) {
		cluster(t, "", b0, b1, global.ID)
		cluster(t, clusterToken, b0, b1)
	})
	t.Run("admission", func(t *testing.T) {
		op := operationFor(t, actor, &iamv1.UpdateAccountMetadata{AccountId: a})
		require.Equal(t, codes.PermissionDenied, status.Code(repo.Create(actor, op)))
		_, err := repo.Get(ctx, op.ID)
		require.ErrorIs(t, err, operations.ErrNotFound)
	})
	t.Run("cancel", func(t *testing.T) {
		_, err := client.Cancel(actor, &operationpb.CancelOperationRequest{OperationId: a1})
		require.Equal(t, codes.NotFound, status.Code(err))
		row, err := repo.Get(ctx, a1)
		require.NoError(t, err)
		require.False(t, row.Done)
	})
	get(t, b0, codes.OK)
	get(t, global.ID, codes.OK)
	view(t, b, false, "", codes.OK)
	_, err = client.Cancel(actor, &operationpb.CancelOperationRequest{OperationId: b1})
	require.NoError(t, err)
	transition(false, 1)
	get(t, a0, codes.OK)
	// E04 requires a fresh traversal after restoration. The original login
	// and grants still work, and B's unchanged view remains resumable.
	view(t, a, false, own, codes.InvalidArgument)
	view(t, a, true, all, codes.InvalidArgument)
	view(t, b, false, peer, codes.OK)
	for _, allAuthors := range []bool{false, true} {
		fresh := view(t, a, allAuthors, "", codes.OK)
		require.NotEmpty(t, fresh)
		view(t, a, allAuthors, fresh, codes.OK)
	}
	for _, f := range []operations.ListFilter{{PageToken: clusterToken}, {AccountID: a, PageToken: accountToken}} {
		rows, next, err := repo.List(actor, f)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Empty(t, rows)
		require.Empty(t, next)
	}
	cluster(t, "", a0, a1, b0, b1, global.ID)
	_, err = client.Cancel(actor, &operationpb.CancelOperationRequest{OperationId: a1})
	require.NoError(t, err)

	t.Run("pending-account-delete-receipt", checkPendingAccountDeleteReceipt)
}

func checkPendingAccountDeleteReceipt(t *testing.T) {
	ctx, pool := catalogPool(t)
	owner := lmPeople(t, pool, "delreceipta", 1)[0]
	other := lmPeople(t, pool, "delreceiptb", 1)[0]
	accountID := func(person domain.UserID) string {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.accounts WHERE owner_user_id=$1", string(person)).Scan(&id))
		return id
	}
	a, b := accountID(owner), accountID(other)
	author, _ := forwardedOperationLoginACR(t, ctx, pool, string(owner), "dra", "1")
	author = edgecredential.From(author)
	stranger := globalOperationLogin(t, ctx, pool, pool, string(other), "drb")
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	client := shared.PublicOperationHandler(repo.PublicResultReads(func(context.Context, domain.ResourceRef) (proto.Message, error) {
		t.Fatal("account deletion receipt reached the resource result reader")
		return nil, nil
	}))
	id := domain.AccountID(a)
	deletion := operationFor(t, author, &iamv1.DeleteAccountMetadata{AccountId: string(id)})
	update := operationFor(t, author, &iamv1.UpdateAccountMetadata{AccountId: string(id)})
	neighbor := operationFor(t, stranger, &iamv1.UpdateAccountMetadata{AccountId: b})
	require.NoError(t, repo.Create(author, deletion))
	require.NoError(t, repo.Create(author, update))
	require.NoError(t, repo.Create(stranger, neighbor))

	get := func(c context.Context, id string, want *operationpb.Operation) {
		t.Helper()
		got, err := client.Get(c, &operationpb.GetOperationRequest{OperationId: id})
		if want == nil {
			require.Equal(t, codes.NotFound, status.Code(err), "%s: %v", id, err)
			require.Nil(t, got)
			return
		}
		require.NoError(t, err)
		require.True(t, proto.Equal(want, got), "%s: unexpected operation receipt %v", id, got)
	}
	closedCancel := func(c context.Context, id string) {
		t.Helper()
		got, err := client.Cancel(c, &operationpb.CancelOperationRequest{OperationId: id})
		require.Equal(t, codes.NotFound, status.Code(err), "%s: %v", id, err)
		require.Nil(t, got)
	}
	transition := func(held bool, rev int64) {
		t.Helper()
		tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1 WHERE account_id=$1 AND revision=$3`, string(id), held, rev)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	pending := &operationpb.Operation{Id: deletion.ID}
	get(author, deletion.ID, pending)
	get(author, update.ID, &operationpb.Operation{Id: update.ID})
	get(stranger, neighbor.ID, &operationpb.Operation{Id: neighbor.ID})
	get(stranger, deletion.ID, nil)
	transition(true, 0)
	get(author, deletion.ID, nil)
	get(author, update.ID, nil)
	closedCancel(author, deletion.ID)
	transition(false, 1)
	get(author, deletion.ID, pending)

	// Commit the account removal separately from MarkDone to hold the worker's
	// post-commit state at a deterministic point.
	writer, err := pg.New(pool, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	require.NoError(t, writer.AccountsW().Delete(ctx, id))
	require.NoError(t, writer.Commit(ctx))
	var removed bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT
 NOT EXISTS (SELECT FROM ONLY kaname.accounts WHERE id=$1)
 AND NOT EXISTS (SELECT FROM kaname.operation_live_target('iam.account',$1))`, string(id)).Scan(&removed))
	require.True(t, removed, "the account and its live generation must be absent")
	row, err := repo.Get(ctx, deletion.ID)
	require.NoError(t, err)
	require.False(t, row.Done)

	get(author, deletion.ID, pending)
	get(stranger, deletion.ID, nil)
	get(author, update.ID, nil)
	get(stranger, neighbor.ID, &operationpb.Operation{Id: neighbor.ID})
	closedCancel(author, deletion.ID)
	closedCancel(stranger, deletion.ID)
	closedCancel(author, update.ID)
	get(author, deletion.ID, pending)

	empty, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	require.NoError(t, repo.MarkDone(ctx, deletion.ID, empty))
	get(author, deletion.ID, &operationpb.Operation{
		Id: deletion.ID, Done: true, Result: &operationpb.Operation_Response{Response: empty},
	})
	get(stranger, deletion.ID, nil)
	get(author, update.ID, nil)
}

// The transition starts after both positive controls have established the
// caller's authority. Observe an actual PostgreSQL wait, then either commit
// or roll it back and check the effect, including the opposite account.
func TestAccountSuspensionTransitionOverlapsOperation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := operationLoginsWithScope(t, pool, true)
	a, b := string(l.a), string(l.b)
	actor := l.presented(t, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	client := shared.PublicOperationHandler(repo.PublicReads())
	operation := func(id string) operations.Operation {
		return operationFor(t, actor, &iamv1.UpdateAccountMetadata{AccountId: id})
	}
	var revision int64
	for _, tc := range []struct {
		name           string
		cancel, commit bool
	}{
		{"admit-rollback", false, false}, {"admit-commit", false, true},
		{"cancel-rollback", true, false}, {"cancel-commit", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, neighbor := operation(a), operation(b)
			if tc.cancel {
				require.NoError(t, repo.Create(actor, target))
				require.NoError(t, repo.Create(actor, neighbor))
			}
			apply := func(c context.Context, op operations.Operation) error {
				if tc.cancel {
					_, err := client.Cancel(c, &operationpb.CancelOperationRequest{OperationId: op.ID})
					return err
				}
				return repo.Create(c, op)
			}
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			tag, err := tx.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=true,revision=revision+1 WHERE account_id=$1 AND revision=$2`, a, revision)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			c, cancel := context.WithTimeout(actor, 12*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- apply(c, target) }()
			pid := tx.Conn().PgConn().PID()
			require.Eventually(t, func() bool {
				var waiting bool
				e := pool.QueryRow(c, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND $1::integer=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
				return e == nil && waiting
			}, 5*time.Second, 10*time.Millisecond)
			require.NoError(t, apply(c, neighbor))
			if tc.commit {
				require.NoError(t, tx.Commit(ctx))
				revision++
			} else {
				require.NoError(t, tx.Rollback(ctx))
			}
			err = <-result
			if tc.commit {
				want := codes.PermissionDenied
				if tc.cancel {
					want = codes.NotFound
				}
				require.Equal(t, want, status.Code(err))
				tag, err = pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=false,revision=revision+1 WHERE account_id=$1 AND revision=$2`, a, revision)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
				revision++
			} else {
				require.NoError(t, err)
			}
			after, err := repo.Get(ctx, target.ID)
			if !tc.cancel && tc.commit {
				require.ErrorIs(t, err, operations.ErrNotFound)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.cancel && !tc.commit, after.Done)
		})
	}
}
