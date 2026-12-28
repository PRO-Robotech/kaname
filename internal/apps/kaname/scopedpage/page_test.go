// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package scopedpage

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
)

func TestScopedContinuation(t *testing.T) {
	ctx := t.Context()
	view := View{Prefix: "mm1.", Login: authzguard.ReadLogin{Subject: "user:person", Session: "login", Account: "account-a"}, Visibility: "first"}
	boundary := pagetoken.Cursor{ID: "row", CreatedAt: time.Unix(42, 123456000).UTC()}
	body := pagetoken.Encode(boundary)
	raw, err := view.Wrap(ctx, body)
	require.NoError(t, err)
	after, err := Parse(view.Prefix, raw, 50)
	require.NoError(t, err)
	require.Equal(t, boundary, *after)
	got, err := view.Unwrap(ctx, raw, after)
	require.NoError(t, err)
	require.Equal(t, body, got)
	for _, change := range []func(*View){
		func(v *View) { v.Prefix = "ml1." },
		func(v *View) { v.Login.Subject = "user:second" },
		func(v *View) { v.Login.Session = "second" },
		func(v *View) { v.Login.Account = "account-b" },
		func(v *View) { v.Account = "account-a" },
		func(v *View) { v.Filter = "different" },
		func(v *View) { v.Visibility = "restored" },
	} {
		other := view
		change(&other)
		got, err = other.Unwrap(ctx, raw, after)
		require.Empty(t, got)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	for _, bad := range []string{body, "mm1.", "mm1." + strings.Repeat("x", 43) + "." + body, raw + ".", raw + "=", raw + "\n"} {
		_, err = Parse(view.Prefix, bad, 1)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	_, err = Parse("ml1.", raw, 1)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = Parse(view.Prefix, raw, 1<<32+1)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	got, err = view.Wrap(ctx, "invalid")
	require.Empty(t, got)
	require.Equal(t, codes.Unavailable, status.Code(err))
	got, err = view.Wrap(ctx, "")
	require.NoError(t, err)
	require.Empty(t, got)
}
