// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
)

func TestCheckRegistrationRequiresDirectModuleWriter(t *testing.T) {
	trust := grpcsrv.NewTrustDomain("kacho.cloud")
	const hop = "spiffe://kacho.cloud/ns/kacho/sa/kaname"
	cases := []struct {
		name string
		ctx  context.Context
		code codes.Code
	}{
		{"writer", newVPCCtx(), codes.OK},
		{"edge", newGatewayCtx(), codes.PermissionDenied},
		{"REST hop", grpcsrv.WithCertIdentityIn(t.Context(), trust, hop, true), codes.PermissionDenied},
		{"anonymous", t.Context(), codes.PermissionDenied},
		{"unverified writer", grpcsrv.WithCertIdentityIn(t.Context(), trust, vpcSAN, false), codes.PermissionDenied},
		{"wrong trust domain", grpcsrv.WithCertIdentityIn(t.Context(), grpcsrv.NewTrustDomain("other.test"), vpcSAN, true), codes.PermissionDenied},
	}
	for _, production := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%t/%s", production, tc.name), func(t *testing.T) {
				policy := testPolicy(production).WithOwnFrontHop(hop)
				if code := status.Code(policy.allow(tc.ctx, internalCheckRegistrationMethod)); code != tc.code {
					t.Fatalf("CheckRegistration admission = %v, want %v", code, tc.code)
				}
			})
		}
	}
}

func TestRegistrationReaderCanOnlyCheckRegistration(t *testing.T) {
	ca := moduleroster.NewCA(t, "registration-reader-ca")
	const san = "spiffe://" + moduleroster.DomainName + "/ns/reader/sa/kacho-vpc"
	roster, err := moduleidentity.ParseWithIssuers([]string{"reader/kacho-vpc=registration-reader@internal#sva0123456789abcdefg"},
		moduleidentity.IssuerSet{"internal": {ca.Cert()}})
	require.NoError(t, err)
	ctx := ca.PeerContext(t, san)
	require.Equal(t, []string{internalCheckRegistrationMethod}, ProfileMethods(moduleidentity.ProfileRegistrationReader))
	require.Contains(t, hopMethodSet(profileMethodSets()), internalCheckMethod)
	gate := NewRelationWriteGate(nil).WithModuleRoster(roster)
	_, err = gate.Authorize(ctx)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	for _, production := range []bool{false, true} {
		policy := testPolicy(production).WithModuleRoster(roster).WithSANAllowlist(map[string][]string{BootstrapMintFullMethod: {san}})
		for _, method := range internalMethods(t) {
			want := codes.PermissionDenied
			if method == internalCheckRegistrationMethod {
				want = codes.OK
			}
			require.Equal(t, want, status.Code(policy.allow(ctx, method)), "method=%s prod=%t", method, production)
		}
		public := NewPublicCallerPolicy(production, nil, nil, func(context.Context) bool { return false }).WithModuleRoster(roster)
		require.Equal(t, codes.PermissionDenied, status.Code(public.allow(ctx, authorizeCheckFullMethod)))
		require.False(t, InternalFrontAdmission(production, roster, moduleroster.Domain())(ca.ConnectionState(t, san)))
	}
}
