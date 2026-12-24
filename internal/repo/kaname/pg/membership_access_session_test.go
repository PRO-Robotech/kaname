// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	membershipLoginUser    = "usr-membership-operator"
	membershipLoginSession = "hss-0123456789abcdefg"
	membershipLoginJTI     = "membership-issuance"
	membershipLoginA       = "acct-membership00001"
	membershipLoginB       = "acct-membership00002"
)

type membershipLoginSessions func(context.Context, domain.UserID, domain.HumanSessionID, string) (domain.HumanSessionID, domain.OperationScope, bool, error)

func (s membershipLoginSessions) OperationSession(ctx context.Context, user domain.UserID, sid domain.HumanSessionID, jti string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return s(ctx, user, sid, jti)
}

func TestResolveMembershipAccessLoginRequiresOneTrustedHumanIssuance(t *testing.T) {
	for _, tc := range []struct {
		name               string
		edit               func(metadata.MD)
		scope              domain.OperationScope
		denySession, raw   bool
		verifiedEarlier    bool
		returnedSID        domain.HumanSessionID
		backendErr         error
		want               codes.Code
		wantSessionLookups int
	}{
		{name: "global", scope: domain.OperationScope{Global: true}, want: codes.OK, wantSessionLookups: 1},
		{name: "forwarded references already normalized", verifiedEarlier: true,
			scope: domain.OperationScope{Global: true}, want: codes.OK, wantSessionLookups: 1},
		{name: "own account", scope: domain.OperationScope{AccountID: membershipLoginA}, want: codes.OK, wantSessionLookups: 1},
		{name: "different account", scope: domain.OperationScope{AccountID: membershipLoginB}, want: codes.PermissionDenied, wantSessionLookups: 1},
		{name: "scope absent", want: codes.PermissionDenied, wantSessionLookups: 1},
		{name: "session and issuance do not match", denySession: true, want: codes.PermissionDenied, wantSessionLookups: 1},
		{name: "different session returned", returnedSID: "hss-abcdefg0123456789", scope: domain.OperationScope{Global: true}, want: codes.PermissionDenied, wantSessionLookups: 1},
		{name: "issuance absent", edit: func(md metadata.MD) { md.Delete(principalwire.MetaTokenJti) }, want: codes.PermissionDenied},
		{name: "session absent", edit: func(md metadata.MD) { md.Delete(principalwire.MetaTokenSessionID) }, want: codes.PermissionDenied},
		{name: "issuance ambiguous", edit: func(md metadata.MD) { md.Append(principalwire.MetaTokenJti, "other") }, want: codes.PermissionDenied},
		{name: "ACR below two", edit: func(md metadata.MD) { md.Set(principalwire.MetaTokenACR, "1") }, want: codes.PermissionDenied},
		{name: "service account", edit: func(md metadata.MD) { md.Set(principalwire.MetaPrincipalType, "service_account") }, want: codes.PermissionDenied},
		{name: "unverified metadata", raw: true, want: codes.PermissionDenied},
		{name: "backend failure", backendErr: errors.New("primary unavailable"), want: codes.Unavailable, wantSessionLookups: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			md := metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, membershipLoginUser,
				principalwire.MetaTokenSessionID, membershipLoginSession, principalwire.MetaTokenJti, membershipLoginJTI,
				principalwire.MetaTokenACR, "2")
			if tc.edit != nil {
				tc.edit(md)
			}
			lookups := 0
			sessions := membershipLoginSessions(func(_ context.Context, user domain.UserID, sid domain.HumanSessionID, jti string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
				lookups++
				require.Equal(t, domain.UserID(membershipLoginUser), user)
				require.Equal(t, domain.HumanSessionID(membershipLoginSession), sid)
				require.Equal(t, membershipLoginJTI, jti)
				if tc.returnedSID != "" {
					sid = tc.returnedSID
				}
				return sid, tc.scope, !tc.denySession, tc.backendErr
			})
			handler := grpc.UnaryHandler(func(ctx context.Context, _ any) (any, error) {
				if tc.verifiedEarlier {
					ctx = edgecredential.From(ctx)
					updated := md.Copy()
					updated.Set(principalwire.MetaTokenJti, "later-metadata")
					ctx = metadata.NewIncomingContext(ctx, updated)
				}
				login, err := resolveMembershipAccessLogin(ctx, sessions, membershipLoginA)
				require.Equal(t, tc.want, status.Code(err))
				if tc.want == codes.OK {
					require.Equal(t, membershipAccessLogin{
						actor: membershipLoginUser, session: membershipLoginSession, issuance: membershipLoginJTI,
						account: membershipLoginA, scope: tc.scope,
					}, login)
				} else {
					require.Zero(t, login)
				}
				return nil, nil
			})
			if !tc.raw {
				chain := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
				for i := len(chain) - 1; i >= 0; i-- {
					interceptor, next := chain[i], handler
					handler = func(ctx context.Context, req any) (any, error) {
						return interceptor(ctx, req, &grpc.UnaryServerInfo{FullMethod: "/kaname.cloud.iam.v1.MembershipService/SuspendAccess"}, next)
					}
				}
			}
			_, err := handler(metadata.NewIncomingContext(t.Context(), md), nil)
			require.NoError(t, err)
			require.Equal(t, tc.wantSessionLookups, lookups)
		})
	}
}

type membershipLoginRow func(...any) error

func (r membershipLoginRow) Scan(dest ...any) error { return r(dest...) }

type membershipLoginTx struct {
	pgx.Tx
	query func(string, ...any) pgx.Row
}

func (t membershipLoginTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	return t.query(sql, args...)
}

func TestMembershipAccessLoginChecksExactScopeAndFactorAtDecision(t *testing.T) {
	login := membershipAccessLogin{
		actor: membershipLoginUser, session: membershipLoginSession, issuance: membershipLoginJTI,
		account: membershipLoginA, scope: domain.OperationScope{AccountID: membershipLoginA},
	}
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, scope string
		current     bool
		readErr     error
		code        codes.Code
	}{
		{name: "account login", scope: "account", current: true, code: codes.OK},
		{name: "global login", scope: "global", current: true, code: codes.OK},
		{name: "no current witness", scope: "account", code: codes.OK},
		{name: "reader error", scope: "global", readErr: errors.New("reader unavailable"), code: codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			login := login
			if tc.scope == "global" {
				login.scope = domain.OperationScope{Global: true}
			}
			queries := 0
			tx := membershipLoginTx{query: func(sql string, args ...any) pgx.Row {
				queries++
				require.Equal(t, "SELECT kaname.membership_access_session_current($1,$2,$3,$4,$5,$6)", sql)
				require.Equal(t, []any{membershipLoginUser, membershipLoginSession, membershipLoginJTI, membershipLoginA, tc.scope, at}, args)
				return membershipLoginRow(func(dest ...any) error {
					*dest[0].(*bool) = tc.current
					return tc.readErr
				})
			}}
			current, err := login.current(t.Context(), tx, at)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.current, current)
			require.Equal(t, 1, queries)
		})
	}
}
