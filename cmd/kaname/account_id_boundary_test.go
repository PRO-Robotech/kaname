// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccountIDBoundaryAndOrigin(t *testing.T) {
	judge := publicIDForm{}
	for _, pair := range [][2]string{{"godjee", "Godjee"}, {"dlputi1u", "dlputi1u-"}, {"acc1a18042d81fb438d6", "acc1a18042d81fb438d "}, {"my-account", "my--account"}} {
		t.Run(pair[0], func(t *testing.T) {
			for _, id := range pair {
				err := judge.Check("account", id)
				req := kaname.NewAccountCreateAuthority(domain.Account{ID: domain.AccountID(id)})
				require.Equal(t, "supplied", req.IDSource)
				if id == pair[0] {
					require.NoError(t, err)
					require.True(t, req.HasIssuedIDOrigin())
					require.Equal(t, codes.InvalidArgument, status.Code(judge.Check("project", id)))
					req.IDSource = "generated"
					require.False(t, req.HasIssuedIDOrigin())
				} else {
					require.Equal(t, codes.InvalidArgument, status.Code(err))
					require.Equal(t, "invalid account id '"+id+"'", status.Convert(err).Message())
					require.False(t, req.HasIssuedIDOrigin())
				}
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
