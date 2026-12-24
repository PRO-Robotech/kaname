// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grant_delegation

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestGrantDelegationReadRequestValidationOrder(t *testing.T) {
	anonymous := context.Background()
	caller := operations.WithPrincipal(anonymous, operations.Principal{Type: "user", ID: "usr00000000000000000"})
	handler := NewHandler(nil, NewGetGrantDelegationUseCase(nil), NewListGrantDelegationsUseCase(nil), nil)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		req  *iamv1.ListGrantDelegationsRequest
		code codes.Code
	}{
		{"raw page size before authentication", anonymous, &iamv1.ListGrantDelegationsRequest{PageSize: 1 << 32}, codes.InvalidArgument},
		{"page token before authentication", anonymous, &iamv1.ListGrantDelegationsRequest{PageToken: "invalid"}, codes.InvalidArgument},
		{"authentication before account format", anonymous, &iamv1.ListGrantDelegationsRequest{AccountId: "invalid/account"}, codes.PermissionDenied},
		{"authenticated account format", caller, &iamv1.ListGrantDelegationsRequest{AccountId: "invalid/account"}, codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := handler.List(tc.ctx, tc.req)
			require.Equal(t, tc.code, status.Code(err), "%v", err)
		})
	}

	req := &iamv1.GetGrantDelegationRequest{GrantDelegationId: "invalid"}
	_, err := handler.Get(anonymous, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = handler.Get(caller, req)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
