// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type accountIDReferenceCase struct {
	id       string
	accepted bool
}

// Account references in §11.5 use the same seven inputs at both RPC boundaries.
var accountIDReferenceCases = []accountIDReferenceCase{
	{"godjee", true},
	{"dlputi1u", true},
	{"acc1a18042d81fb438d6", true},
	{"Godjee", false},
	{"dlputi1u-", false},
	{"rol000000000sysadmin", false},
	{"rol000000000sysviewer", false},
}

func TestAccountIDBoundaryAndOrigin(t *testing.T) {
	judge := publicIDForm{}
	cases := []accountIDReferenceCase{
		{"acc1a18042d81fb438d ", false},
		{"my-account", true},
		{"my--account", false},
	}
	for _, tc := range append(cases, accountIDReferenceCases...) {
		t.Run(tc.id, func(t *testing.T) {
			err := judge.Check("account", tc.id)
			req := kaname.NewAccountCreateAuthority(domain.Account{ID: domain.AccountID(tc.id)})
			require.Equal(t, "supplied", req.IDSource)
			if tc.accepted {
				require.NoError(t, err)
				require.True(t, req.HasIssuedIDOrigin())
				require.Equal(t, codes.InvalidArgument, status.Code(judge.Check("project", tc.id)))
				req.IDSource = "generated"
				require.False(t, req.HasIssuedIDOrigin())
			} else {
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				require.Equal(t, "invalid account id '"+tc.id+"'", status.Convert(err).Message())
				require.False(t, req.HasIssuedIDOrigin())
			}
		})
	}
	auto := kaname.NewAccountCreateAuthority(domain.Account{})
	require.Equal(t, "generated", auto.IDSource)
	require.True(t, auto.HasIssuedIDOrigin())
	auto.Account.ID = "godjee"
	require.False(t, auto.HasIssuedIDOrigin())
	auto.IDSource = "supplied"
	require.False(t, auto.HasIssuedIDOrigin())
}

func accountIDCreateAdmission(t *testing.T, ctx context.Context, in testPublicChainInputs) {
	t.Helper()
	decider := &formProbeDecider{}
	in.decider = decider
	chain := testPublicChain(t, in)
	h := account.NewHandler(account.NewCreateAccountUseCase(nil, nil), nil, nil, nil, nil)
	method := &grpc.UnaryServerInfo{FullMethod: iamv1.AccountService_Create_FullMethodName}
	for _, id := range []string{"godjee", "Godjee"} {
		req := &iamv1.CreateAccountRequest{Id: id}
		called := false
		_, err := chain(ctx, req, method, func(ctx context.Context, req any) (any, error) {
			called = true
			return h.Create(ctx, req.(*iamv1.CreateAccountRequest))
		})
		require.True(t, called, "Create(%q) did not reach its admission check", id)
		require.Empty(t, decider.asked, "Create(%q) queried the object door", id)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%q", id)
		require.Equal(t, "Illegal argument ownerUserId (an Account is owned by a user; principal type is service_account)", status.Convert(err).Message(), "%q", id)
	}
}
