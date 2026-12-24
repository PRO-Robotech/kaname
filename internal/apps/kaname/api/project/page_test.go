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
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	repoproject "github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

func TestProjectPageIsBoundToOneTraversal(t *testing.T) {
	ctx := ctxAs("reader")
	view := authzguard.ReadLogin{Subject: "user:reader"}
	c := pagetoken.Cursor{CreatedAt: time.Unix(42, 123456789).UTC(), ID: "first"}
	f := repoproject.ListFilter{AccountID: "account-a", Filter: "name=\"demo\"", PageSize: 1}
	f.PageToken = projectPage(view, f).Token(ctx, c)
	got, err := parseProjectPage(f.PageToken, 2)
	require.NoError(t, err)
	require.Equal(t, c, *got)
	resized := f
	resized.PageSize = 2
	require.Equal(t, f.PageToken, projectPage(view, resized).Token(ctx, c))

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
	a := authzguard.ReadLogin{Subject: "user:reader", Session: "login-a", Account: "account-a"}
	cursor := projectPage(a, request).Token(ctx, c)
	for _, change := range []authzguard.ReadLogin{
		{Subject: a.Subject, Session: "login-b", Account: a.Account},
		{Subject: a.Subject, Session: a.Session, Account: "account-b"},
		{Subject: a.Subject, Session: a.Session},
	} {
		require.NotEqual(t, cursor, projectPage(change, request).Token(ctx, c))
	}
	require.True(t, a.Allows(a.Account))
	require.False(t, a.Allows("account-b"))
	for _, requested := range []domain.AccountID{"", a.Account} {
		account, ok := projectSelection(a, requested)
		require.True(t, ok)
		require.Equal(t, a.Account, account)
	}
	_, ok := projectSelection(a, "account-b")
	require.False(t, ok)
	global := authzguard.ReadLogin{Subject: a.Subject, Session: "global"}
	direct := authzguard.ReadLogin{Subject: a.Subject, Standing: "credential-one"}
	other := authzguard.ReadLogin{Subject: a.Subject, Standing: "credential-two"}
	forwarded := authzguard.ReadLogin{Subject: a.Subject, ForwardedSubject: true}
	require.NotEqual(t, projectPage(direct, request).Token(ctx, c), projectPage(other, request).Token(ctx, c))
	require.NotEqual(t, projectPage(direct, request).Token(ctx, c), projectPage(forwarded, request).Token(ctx, c))
	require.NotEqual(t, projectPage(global, request).Token(ctx, c), projectPage(forwarded, request).Token(ctx, c))
	require.True(t, global.Allows("account-b"))
	account, ok := projectSelection(global, "")
	require.True(t, ok)
	require.Empty(t, account)
}

func TestProjectPageFormatBeforeRead(t *testing.T) {
	legacy := shared.EncodeVisiblePageToken(shared.VisibleCursor{CreatedAt: time.Unix(42, 0), ID: "first"})
	for _, raw := range []string{legacy, "pv1.", "pv1.bad.invalid", "pv2.", "pv2.bad.invalid", strings.Repeat("x", 1025)} {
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
	view := authzguard.ReadLogin{Subject: "user:reader"}
	boundary := pagetoken.Cursor{CreatedAt: time.Unix(94, 0).UTC(), ID: "last"}
	request := repoproject.ListFilter{PageSize: 1}
	request.PageToken = projectPage(view, request).Token(pin(original), boundary)
	reconfirmed := original
	reconfirmed.ConfirmedAt = original.ConfirmedAt.Add(time.Minute)
	require.Equal(t, request.PageToken, projectPage(view, request).Token(pin(reconfirmed), boundary))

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
