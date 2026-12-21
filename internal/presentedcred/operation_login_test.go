// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/credsecret"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
)

type loginProbe struct {
	account domain.AccountID
	err     error
	calls   int
}

func (l *loginProbe) OperationSession(_ context.Context, user domain.UserID, sid domain.HumanSessionID, jti string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	l.calls++
	if user != testPrincipalID || (sid != "session-a" && jti != "tok-"+testSubject) || l.err != nil {
		return "", domain.OperationScope{}, false, l.err
	}
	return "session-a", domain.OperationScope{AccountID: l.account}, true, nil
}

func operationContext(t *testing.T, s *stand, token string) context.Context {
	t.Helper()
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		presentedcred.MetadataKey, "Bearer "+token,
		"x-operation-scope", "global", "x-account-id", "other-account", "x-session-id", "other-session",
	))
	var verified context.Context
	_, err := s.reader.UnaryOver(nil)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/corelib.operation.OperationService/Get"},
		func(c context.Context, _ any) (any, error) { verified = c; return nil, nil })
	require.NoError(t, err)
	require.NotNil(t, verified)
	return verified
}

func TestOperationLogin_RequiresCurrentConfirmedScope(t *testing.T) {
	s := newStand(t)
	p := operations.Principal{Type: "user", ID: testPrincipalID}
	session := &loginProbe{account: "account-a"}
	ctx := operationContext(t, s, s.good(t))
	login, ok, err := authzguard.ResolveOperationLogin(ctx, session)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, domain.HumanSessionID("session-a"), login.Session)
	require.True(t, login.Scope.Allows("account-a"))
	require.False(t, login.Scope.Allows("other-account"))
	require.False(t, login.Scope.Allows(""))
	require.Equal(t, "tok-"+testSubject, login.CredentialID)
	for _, unproven := range []context.Context{
		context.Background(), operations.WithPrincipal(context.Background(), p),
		withTrustedForwarded(p)(context.Background()),
		callerorigin.WithCredentialID(ctx, "different"),
		operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: "different"}),
		callerorigin.WithSessionID(ctx, "other-session"),
	} {
		got, allowed, err := authzguard.ResolveOperationLogin(unproven, session)
		require.NoError(t, err)
		require.False(t, allowed)
		require.Zero(t, got)
	}
	session.account = ""
	_, ok, err = authzguard.ResolveOperationLogin(ctx, session)
	require.NoError(t, err)
	require.False(t, ok)
	session.err = errors.New("source unavailable")
	_, ok, err = authzguard.ResolveOperationLogin(ctx, session)
	require.ErrorIs(t, err, session.err)
	require.False(t, ok)
}

func TestOperationLogin_StandingEvidence(t *testing.T) {
	s := newStand(t)
	session := &loginProbe{account: "account-a"}
	for _, tc := range []struct {
		kind     string
		user, sa any
		valid    bool
	}{
		{"user", "personal", nil, true}, {"service_account", nil, "service", true},
		{"user", "personal", "service", false}, {"user", nil, "service", false},
		{"user", "", nil, false}, {"user", true, nil, false}, {"service_account", nil, nil, false},
		{"service_account", "personal", nil, false},
	} {
		m := goodMint(s.key, s.now)
		m.claims[domain.ClaimPrincipalType] = tc.kind
		if tc.user != nil {
			m.claims[domain.ClaimUserOAuthClientID] = tc.user
		}
		if tc.sa != nil {
			m.claims[domain.ClaimSAKeyID] = tc.sa
		}
		ctx := operationContext(t, s, m.sign(t))
		login, ok, err := authzguard.ResolveOperationLogin(ctx, session)
		require.NoError(t, err)
		require.Equal(t, tc.valid, ok, "%v", tc)
		require.Equal(t, tc.valid, login.Scope.Global)
		require.Empty(t, login.Session)
		_, ok, err = authzguard.ResolveOperationLogin(callerorigin.WithSessionID(ctx, "session-a"), session)
		require.NoError(t, err)
		require.False(t, ok)
	}
	require.Zero(t, session.calls)
}

func TestOperationLogin_ResolvedBasic(t *testing.T) {
	for _, kind := range []string{"user", "service_account"} {
		raw, _, err := credsecret.Mint("sak-direct")
		require.NoError(t, err)
		s := newStand(t, func(c *presentedcred.Config, s *stand) {
			c.BasicCredentials = &basicAuthorityProbe{credential: domain.BasicCredential{PrincipalType: kind, PrincipalID: testPrincipalID, CredentialID: "sak-direct", ExpiresAt: s.now.Add(time.Hour)}}
		})
		login, ok, err := authzguard.ResolveOperationLogin(operationContext(t, s, raw), nil)
		require.NoError(t, err)
		require.True(t, ok)
		require.True(t, login.Scope.Global)
		require.Equal(t, kind, login.Principal.Type)
		require.Equal(t, "sak-direct", login.CredentialID)
	}
}
