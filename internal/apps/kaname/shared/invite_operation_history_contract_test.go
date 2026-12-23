// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"testing"

	apiv1 "github.com/PRO-Robotech/corelib/api/corelib/api/v1"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestInviteTransitionPreservesHistoryContracts(t *testing.T) {
	const userID, accountID = "usr_a", "acc_b"
	for _, tc := range []struct {
		service, method, path, metadata string
		stored                          string
		decoded, result                 proto.Message
	}{
		{
			service: "UserService", method: "Invite", path: "/iam/v1/users:invite",
			metadata: "InviteUserMetadata", stored: "\x0a\x05usr_a\x12\x05acc_b\x1a\x07old-url",
			decoded: &iamv1.InviteUserMetadata{UserId: userID, AccountId: accountID},
			result:  &iamv1.User{Id: userID},
		},
		{
			service: "MembershipService", method: "Create", path: "/iam/v1/memberships",
			metadata: "CreateMembershipMetadata", stored: "\x0a\x05acc_b\x12\x05usr_a",
			decoded: &iamv1.CreateMembershipMetadata{UserId: userID, AccountId: accountID},
			result:  &iamv1.Membership{Id: "mbr_c", UserId: userID, AccountId: accountID},
		},
	} {
		t.Run(tc.service, func(t *testing.T) {
			descriptor, err := protoregistry.GlobalFiles.FindDescriptorByName(
				protoreflect.FullName("kaname.cloud.iam.v1." + tc.service + "." + tc.method),
			)
			require.NoError(t, err)
			method := descriptor.(protoreflect.MethodDescriptor)
			options := method.Options()
			require.Equal(t, "corelib.operation.Operation", string(method.Output().FullName()))
			require.Equal(t, tc.path, proto.GetExtension(options, annotations.E_Http).(*annotations.HttpRule).GetPost())
			contract := proto.GetExtension(options, apiv1.E_Operation).(*apiv1.Operation)
			require.Equal(t, tc.metadata, contract.GetMetadata())
			require.Equal(t, string(tc.result.ProtoReflect().Descriptor().Name()), contract.GetResponse())

			metadata := &anypb.Any{TypeUrl: iamOperationTypePrefix + tc.metadata, Value: []byte(tc.stored)}
			decoded, err := metadata.UnmarshalNew()
			require.NoError(t, err)
			decoded.ProtoReflect().SetUnknown(nil)
			require.True(t, proto.Equal(tc.decoded, decoded))

			// Новый допуск не принимает выведенные из контракта поля.
			freshMetadata, err := anypb.New(tc.decoded)
			require.NoError(t, err)
			command, ok := OperationCommandAtAdmission(context.Background(), freshMetadata)
			require.True(t, ok)
			require.Equal(t, domain.ResourceRef{Type: "iam.account", ID: accountID}, command.Object)

			response, err := anypb.New(tc.result)
			require.NoError(t, err)
			op := &operations.Operation{ID: "original-op", Done: true, Metadata: metadata, Response: response}
			entry := HistoryOperationToProto(op)
			require.Equal(t, op.ID, entry.GetId())
			require.True(t, entry.GetDone())
			require.Equal(t, tc.method, entry.GetDescription())
			require.Nil(t, entry.GetMetadata())
			require.True(t, entry.GetResponse().MessageIs(&emptypb.Empty{}))
			require.Equal(t, []byte(tc.stored), op.Metadata.GetValue())
		})
	}
}
