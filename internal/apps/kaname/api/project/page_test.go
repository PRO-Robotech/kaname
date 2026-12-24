// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repoproject "github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

func TestProjectPageIsBoundToOneTraversal(t *testing.T) {
	ctx := ctxAs("reader")
	view := projectReadScope{subject: "user:reader"}
	c := pagetoken.Cursor{CreatedAt: time.Unix(42, 123456789).UTC(), ID: "first"}
	f := repoproject.ListFilter{AccountID: "account-a", Filter: "name=\"demo\"", PageSize: 1}
	f.PageToken = view.pageToken(ctx, f, c)
	got, err := parseProjectPage(f.PageToken, 2)
	require.NoError(t, err)
	require.Equal(t, c, *got)
	resized := f
	resized.PageSize = 2
	require.Equal(t, f.PageToken, view.pageToken(ctx, resized, c))

	// A continuation that belongs to a different traversal is rejected
	// before evaluating any grants.
	uc := NewListProjectsUseCase(newListFakeRepo()).WithRelationStore(&relationQueriesStub{})
	for _, tc := range []struct {
		name            string
		ctx             context.Context
		account, filter string
	}{
		{"account", ctx, "account-b", f.Filter},
		{"unfiltered_accounts", ctx, "", f.Filter},
		{"query", ctx, string(f.AccountID), ""},
		{"principal", ctxAs("other"), string(f.AccountID), f.Filter},
		{"machine", operations.WithPrincipal(ctx, operations.Principal{Type: "service_account", ID: "reader"}), string(f.AccountID), f.Filter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := f
			request.AccountID = domain.AccountID(tc.account)
			request.Filter = tc.filter
			rows, next, err := uc.Execute(tc.ctx, request)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Empty(t, rows)
			require.Empty(t, next)
		})
	}
}

func TestProjectPageLoginScope(t *testing.T) {
	ctx := context.Background()
	c := pagetoken.Cursor{CreatedAt: time.Unix(42, 0), ID: "first"}
	request := repoproject.ListFilter{PageSize: 1}
	a := projectReadScope{subject: "user:reader", session: "login-a", account: "account-a"}
	cursor := a.pageToken(ctx, request, c)
	for _, change := range []projectReadScope{
		{subject: a.subject, session: "login-b", account: a.account},
		{subject: a.subject, session: a.session, account: "account-b"},
		{subject: a.subject, session: a.session},
	} {
		require.NotEqual(t, cursor, change.pageToken(ctx, request, c))
	}
	require.True(t, a.allows(a.account))
	require.False(t, a.allows("account-b"))
	for _, requested := range []domain.AccountID{"", a.account} {
		account, ok := a.selection(requested)
		require.True(t, ok)
		require.Equal(t, a.account, account)
	}
	_, ok := a.selection("account-b")
	require.False(t, ok)
	global := projectReadScope{subject: a.subject, session: "global"}
	direct := projectReadScope{subject: a.subject, standing: "credential-one"}
	other := projectReadScope{subject: a.subject, standing: "credential-two"}
	forwarded := projectReadScope{subject: a.subject, forwardedSubject: true}
	require.NotEqual(t, direct.pageToken(ctx, request, c), other.pageToken(ctx, request, c))
	require.NotEqual(t, direct.pageToken(ctx, request, c), forwarded.pageToken(ctx, request, c))
	require.NotEqual(t, global.pageToken(ctx, request, c), forwarded.pageToken(ctx, request, c))
	require.True(t, global.allows("account-b"))
	account, ok := global.selection("")
	require.True(t, ok)
	require.Empty(t, account)
}

func TestProjectPageFormatBeforeRead(t *testing.T) {
	legacy := shared.EncodeVisiblePageToken(shared.VisibleCursor{CreatedAt: time.Unix(42, 0), ID: "first"})
	for _, raw := range []string{legacy, "pv1.", "pv1.bad.invalid", strings.Repeat("x", 1025)} {
		_, err := parseProjectPage(raw, 1)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	_, err := parseProjectPage("", 1<<32+1)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestProjectPageRequiresSamePublication(t *testing.T) {
	ctx := ctxAs("reader")
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	original := authzsnapshot.Snapshot{
		Revision: 5, Digest: "current", CatalogID: "published", ConfirmedAt: time.Unix(100, 0),
		Plans: plans, Facts: &catalog.Facts{},
	}
	pin := func(snapshot authzsnapshot.Snapshot) context.Context {
		t.Helper()
		pinned, err := authzsnapshot.WithContext(ctx, &snapshot)
		require.NoError(t, err)
		return pinned
	}
	view := projectReadScope{subject: "user:reader"}
	boundary := pagetoken.Cursor{CreatedAt: time.Unix(94, 0).UTC(), ID: "last"}
	request := repoproject.ListFilter{PageSize: 1}
	request.PageToken = view.pageToken(pin(original), request, boundary)
	reconfirmed := original
	reconfirmed.ConfirmedAt = original.ConfirmedAt.Add(time.Minute)
	require.Equal(t, request.PageToken, view.pageToken(pin(reconfirmed), request, boundary))

	republished, newCatalog, newModel := original, original, original
	republished.Revision++
	newCatalog.CatalogID = "changed"
	newModel.Digest = "changed"
	uc := NewListProjectsUseCase(newListFakeRepo()).WithRelationStore(&relationQueriesStub{})
	for _, other := range []context.Context{pin(republished), pin(newCatalog), pin(newModel), ctx} {
		rows, next, err := uc.Execute(other, request)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Empty(t, rows)
		require.Empty(t, next)
	}
}
