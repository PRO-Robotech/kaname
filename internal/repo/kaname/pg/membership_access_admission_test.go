// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestMembershipAccessUsesDedicatedAdmission(t *testing.T) {
	const account = "acc00000000000000001"
	actor := operations.Principal{Type: "user", ID: "usr00000000000000001"}
	repo := &OperationRepo{}
	for _, meta := range []proto.Message{
		&iamv1.SuspendMembershipMetadata{AccountId: account},
		&iamv1.ResumeMembershipMetadata{AccountId: account},
		&iamv1.SuspendAccountMetadata{AccountId: account},
		&iamv1.ResumeAccountMetadata{AccountId: account},
	} {
		op, err := operations.New(domain.PrefixOperationIAM, "access transition", meta)
		require.NoError(t, err)
		require.Equal(t, codes.PermissionDenied, status.Code(repo.Create(t.Context(), op)))
		require.Equal(t, codes.PermissionDenied, status.Code(repo.CreateWithPrincipal(t.Context(), op, actor)))
	}
}
