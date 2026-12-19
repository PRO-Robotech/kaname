// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
)

func TestServiceFormKeepsModuleActorAndChecksTheForwarder(t *testing.T) {
	const san = "spiffe://kacho.cloud/ns/apps/sa/team-registry-work"
	const gateway = "spiffe://kacho.cloud/ns/apps/sa/team-api-gateway-work"
	const own = "spiffe://kacho.cloud/ns/apps/sa/kaname"
	const foreign = "spiffe://kacho.cloud/ns/other/sa/team-registry-work"
	ca := moduleroster.NewCA(t, "modules")
	other := moduleroster.NewCA(t, "other")
	roster, err := moduleidentity.ServiceForm("team-{service}-work").ParseWithIssuers(
		[]string{"apps/team-registry-work=module-writer@internal", "apps/team-api-gateway-work=edge@internal"},
		moduleidentity.IssuerSet{"internal": []*x509.Certificate{ca.Cert()}})
	require.NoError(t, err)
	d := moduleroster.Domain()
	require.NoError(t, roster.RequireForwarders(d, []string{gateway, own}, own))
	for _, unknown := range []string{foreign, own + "-other", "spiffe://kacho.cloud/ns/apps/sa/wrong-api-gateway-work"} {
		require.ErrorContains(t, roster.RequireForwarders(d, []string{gateway, unknown}, own), "trusted-forwarder-sans")
	}
	require.True(t, PeerIsGateway(roster, d, ca.ConnectionState(t, gateway)))
	require.False(t, PeerIsGateway(roster, d, other.ConnectionState(t, gateway)))
	policy := NewCallerPolicy(true, GatewayFrontedInternalRPCs()).WithModuleRoster(roster).WithOwnFrontHop(own)
	handler := policy.Unary()
	gate := NewRelationWriteGate(nil).WithModuleRoster(roster)
	calls := 0
	invoke := func(ctx context.Context) error {
		_, err := handler(ctx, nil, &grpc.UnaryServerInfo{FullMethod: internalRegisterResourceMethod}, func(checked context.Context, _ any) (any, error) {
			calls++
			service, err := gate.Authorize(checked)
			require.NoError(t, err)
			actor, name, ok := ModuleActor(checked)
			require.True(t, ok)
			require.Equal(t, "registry", service)
			require.Equal(t, service, name)
			require.Equal(t, "service_account:"+ServiceAccountIDForService("registry"), actor)
			return nil, nil
		})
		return err
	}
	require.NoError(t, invoke(ca.PeerContext(t, san)))
	for _, ctx := range []context.Context{ca.PeerContext(t, foreign), other.PeerContext(t, san)} {
		require.Equal(t, codes.PermissionDenied, status.Code(invoke(ctx)))
	}
	require.Equal(t, 1, calls)
}
