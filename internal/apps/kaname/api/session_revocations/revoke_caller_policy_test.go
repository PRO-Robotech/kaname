// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package session_revocations

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestRevoke_ProductionCallerPolicy(t *testing.T) {
	const (
		gateway = moduleidentity.AccountPrefix + "api-gateway"
		client  = moduleidentity.AccountPrefix + "client"
		base    = "spiffe://" + moduleroster.DomainName + "/ns/"
		hopSAN  = base + "identity/sa/kaname"
	)
	roster, err := moduleidentity.Parse([]string{
		"edge/" + gateway + "=edge",
		"edge/" + client + "=edge",
		"workers/" + gateway + "=module-writer",
	})
	require.NoError(t, err)
	policy := authzguard.NewCallerPolicy(true, authzguard.GatewayFrontedInternalRPCs()).
		WithModuleRoster(roster).WithOwnFrontHop(hopSAN)
	unary := policy.Unary()
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.InternalSessionRevocationsService_Revoke_FullMethodName}

	gatewaySAN := base + "edge/sa/" + gateway
	verifiedGateway := moduleroster.IdentityContext(gatewaySAN)
	user := "usr_alice"
	one := &iamv1.RevokeRequest{UserId: user, TokenJti: "jti-1"}
	all := &iamv1.RevokeRequest{UserId: user, RevokeAllUserTokens: true}
	both := &iamv1.RevokeRequest{UserId: user, TokenJti: "jti-1", RevokeAllUserTokens: true}
	for _, tc := range []struct {
		name                       string
		ctx                        context.Context
		req                        *iamv1.RevokeRequest
		code                       codes.Code
		singleWrites, cutoffWrites int
	}{
		{"gateway revokes one token", verifiedGateway, one, codes.OK, 1, 0},
		{"gateway revokes all user tokens", verifiedGateway, all, codes.OK, 0, 1},
		{"gateway requests both revocations", verifiedGateway, both, codes.OK, 1, 1},
		{"gateway omits target", verifiedGateway, &iamv1.RevokeRequest{}, codes.InvalidArgument, 0, 0},
		{"gateway omits revocation", verifiedGateway, &iamv1.RevokeRequest{UserId: user}, codes.InvalidArgument, 0, 0},
		{"different edge service", moduleroster.IdentityContext(base + "edge/sa/" + client), both, codes.PermissionDenied, 0, 0},
		{"gateway name on writer profile", moduleroster.IdentityContext(base + "workers/sa/" + gateway), both, codes.PermissionDenied, 0, 0},
		{"gateway outside roster", moduleroster.IdentityContext(base + "other/sa/" + gateway), both, codes.PermissionDenied, 0, 0},
		{"unverified gateway", (moduleroster.Form{SAN: gatewaySAN}).Context(context.Background()), both, codes.PermissionDenied, 0, 0},
		{"own REST front", moduleroster.IdentityContext(hopSAN), both, codes.PermissionDenied, 0, 0},
		{"no certificate", context.Background(), both, codes.PermissionDenied, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &fakeRevoker{}
			h, ops := newHandlerWithOps(writer, nil)
			_, err := unary(tc.ctx, tc.req, info, func(ctx context.Context, req any) (any, error) {
				return h.Revoke(ctx, req.(*iamv1.RevokeRequest))
			})
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.singleWrites, writer.callCnt)
			require.Equal(t, tc.cutoffWrites, writer.allCnt)
			if tc.code != codes.OK {
				require.Empty(t, ops.calls)
			}
		})
	}
}
