// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	permissioncatalog "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/permission_catalog"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestPermissionCatalogUsesOnePublicationAcrossConfirmedLogins(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	session := hsSession(domain.UserID(logins.first.ctx.UserID), ceremonyPad("ct116"), time.Now().UTC().Add(-time.Minute))
	session.OperationScope = domain.OperationScope{Global: true}
	sessions := pg.NewHumanSessionRepo(pool)
	hsIssue(t, sessions, session)
	ceremony := siblingOf(logins.first.ctx, "ct116")
	ceremony.SessionID = string(session.ID)
	globalScene := logins.rig.exchangeIn(t, ceremony, 0x4ca1)
	global, accountA, accountB := logins.presented(t, globalScene), logins.presented(t, logins.first), logins.presented(t, logins.second)

	// PostgreSQL supplies the initial catalog and authenticates each login.
	// The publication source allows a deterministic change during a request.
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	halves, err := pg.NewCatalogRepo(pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	prior, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	const module = "catalogtest"
	halves.Live.Modules = append(halves.Live.Modules, module)
	halves.Live.Resources = append(halves.Live.Resources, catalog.ResourceRow{Module: module, Resource: "entry", ObjectType: "catalogtest_entry"})
	halves.Live.Verbs = append(halves.Live.Verbs, catalog.VerbRow{Module: module, Resource: "entry", Verb: "get", PerObject: true})
	updated, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := &catalogLoginPublication{head: authzsnapshot.Snapshot{Revision: 1, Digest: "catalog-login-1", Plans: plans, Facts: prior}}
	store, err := authzsnapshot.NewStore(source, time.Minute)
	require.NoError(t, err)
	require.NoError(t, store.Refresh(ctx))
	pin, err := authorizeapp.PublicationUnary(store)
	require.NoError(t, err)
	h := permissioncatalog.NewPublicHandler(permissioncatalog.NewListPermissionCatalogUseCase(nil), sessions.ActiveReadSessions())
	req := &iamv1.ListPermissionCatalogRequest{}
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.PermissionCatalogService_ListPermissionCatalog_FullMethodName}
	read := func(c context.Context, _ any) (any, error) {
		return h.ListPermissionCatalog(c, req)
	}
	call := func(c context.Context) *iamv1.ListPermissionCatalogResponse {
		t.Helper()
		out, err := pin(c, req, info, read)
		require.NoError(t, err)
		return out.(*iamv1.ListPermissionCatalogResponse)
	}
	assertSame := func(want *iamv1.ListPermissionCatalogResponse, callers ...context.Context) {
		t.Helper()
		for i, caller := range callers {
			require.True(t, proto.Equal(want, call(caller)), "catalog differs for login %d", i)
		}
	}
	baseline := call(global)
	require.NotEmpty(t, baseline.GetModules())
	assertSame(baseline, accountA, accountB)
	for _, scene := range []codeScene{globalScene, logins.first, logins.second} {
		forwarded := callForwardedProjectRead(t, membershipForwardedSession(ctx, scene), info.FullMethod, req,
			func(c context.Context, req any) (any, error) { return pin(c, req, info, read) })
		require.True(t, proto.Equal(baseline, forwarded.(*iamv1.ListPermissionCatalogResponse)))
	}
	for _, caller := range []context.Context{ctx, operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: logins.first.ctx.UserID})} {
		out, err := pin(caller, req, info, read)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		require.Nil(t, out)
	}
	withoutReader := permissioncatalog.NewHandler(permissioncatalog.NewListPermissionCatalogUseCase(catalog.Fixed{F: prior}))
	_, err = withoutReader.ListPermissionCatalog(accountA, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "the session still needs confirmation when a reader was not provided")

	out, err := pin(accountA, req, info, func(pinned context.Context, _ any) (any, error) {
		projected, err := h.ListPermissionCatalog(pinned, req)
		require.NoError(t, err)
		require.True(t, proto.Equal(baseline, projected))
		source.head = authzsnapshot.Snapshot{Revision: 2, Digest: "catalog-login-2", Plans: plans, Facts: updated}
		require.NoError(t, store.Refresh(ctx))
		return projected, nil
	})
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, out, "the former pin must not return a catalog after the publication changes")
	next := call(global)
	require.Len(t, next.GetModules(), len(baseline.GetModules())+1)
	assertSame(next, accountA, accountB)

	changed, err := pool.Exec(ctx, `UPDATE ONLY kaname.authority_account_access_state SET suspended=true,revision=revision+1 WHERE account_id=$1`, logins.a)
	require.NoError(t, err)
	require.EqualValues(t, 1, changed.RowsAffected())
	out, err = pin(accountA, req, info, read)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Nil(t, out, "the former login for A no longer establishes an authenticated read")
	assertSame(next, global, accountB)
}

type catalogLoginPublication struct{ head authzsnapshot.Snapshot }

func (s *catalogLoginPublication) LoadActivePublication(context.Context) (authzsnapshot.Snapshot, error) {
	head := s.head
	head.ConfirmedAt = time.Now()
	return head, nil
}

func (s *catalogLoginPublication) ConfirmActivePublication(_ context.Context, seen *authzsnapshot.Snapshot) (time.Time, error) {
	if seen.Revision != s.head.Revision || seen.Digest != s.head.Digest {
		return time.Time{}, authzsnapshot.ErrUnconfirmed
	}
	return time.Now(), nil
}
