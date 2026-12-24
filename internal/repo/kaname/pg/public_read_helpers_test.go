// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
)

// Requests must never fall back to a verdict outside the page transaction.
type unusedPageRelations struct{ t *testing.T }

func (s unusedPageRelations) Check(context.Context, string, string, string) (bool, error) {
	s.t.Fatal("outside point check")
	return false, nil
}
func (s unusedPageRelations) CheckWithContext(context.Context, string, string, string, map[string]any) (bool, error) {
	s.t.Fatal("outside check")
	return false, nil
}
func (s unusedPageRelations) BatchCheckWithContext(context.Context, string, string, []string, map[string]any) ([]bool, error) {
	s.t.Fatal("outside batch")
	return nil, nil
}
func (s unusedPageRelations) ListSubjects(context.Context, string, string, string, int, string) ([]string, string, error) {
	s.t.Fatal("outside subjects")
	return nil, "", nil
}

func membershipForwardedSession(ctx context.Context, login codeScene) context.Context {
	return metadata.NewIncomingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "user",
		principalwire.MetaPrincipalID, login.ctx.UserID,
		edgecredential.MetaSessionID, login.ctx.SessionID,
	))
}

func callForwardedProjectRead(t *testing.T, ctx context.Context, method string, req any, handler grpc.UnaryHandler) any {
	t.Helper()
	info := &grpc.UnaryServerInfo{FullMethod: method}
	chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary())
	for i := len(chain) - 1; i >= 0; i-- {
		interceptor, next := chain[i], handler
		handler = func(c context.Context, req any) (any, error) {
			return interceptor(c, req, info, next)
		}
	}
	result, err := handler(ctx, req)
	require.NoErrorf(t, err, "%s with the forwarded session", method)
	return result
}
