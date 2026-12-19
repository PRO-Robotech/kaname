// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
