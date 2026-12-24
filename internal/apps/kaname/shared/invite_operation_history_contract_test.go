// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"testing"

	apiv1 "github.com/PRO-Robotech/corelib/api/corelib/api/v1"
	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestMembershipCreateOperationContract(t *testing.T) {
	const userID, accountID = "usr_a", "acc_b"
	descriptor, err := protoregistry.GlobalFiles.FindDescriptorByName("kaname.cloud.iam.v1.MembershipService.Create")
	require.NoError(t, err)
	method := descriptor.(protoreflect.MethodDescriptor)
	options := method.Options()
	require.Equal(t, "corelib.operation.Operation", string(method.Output().FullName()))
	require.Equal(t, "/iam/v1/memberships", proto.GetExtension(options, annotations.E_Http).(*annotations.HttpRule).GetPost())
	contract := proto.GetExtension(options, apiv1.E_Operation).(*apiv1.Operation)
	require.Equal(t, "CreateMembershipMetadata", contract.GetMetadata())
	require.Equal(t, "Membership", contract.GetResponse())

	const stored = "\x0a\x05acc_b\x12\x05usr_a"
	metadata := &anypb.Any{TypeUrl: iamOperationTypePrefix + "CreateMembershipMetadata", Value: []byte(stored)}
	decoded, err := metadata.UnmarshalNew()
	require.NoError(t, err)
	require.True(t, proto.Equal(&iamv1.CreateMembershipMetadata{UserId: userID, AccountId: accountID}, decoded))
	command, ok := OperationCommandAtAdmission(t.Context(), metadata)
	require.True(t, ok)
	require.Equal(t, domain.ResourceRef{Type: "iam.account", ID: accountID}, command.Object)

	response, err := anypb.New(&iamv1.Membership{Id: "mbr_c", UserId: userID, AccountId: accountID})
	require.NoError(t, err)
	op := &operations.Operation{ID: "membership-op", Done: true, Metadata: metadata, Response: response}
	entry := HistoryOperationToProto(op)
	require.Equal(t, op.ID, entry.GetId())
	require.True(t, entry.GetDone())
	require.Equal(t, "Create", entry.GetDescription())
	require.Nil(t, entry.GetMetadata())
	require.True(t, entry.GetResponse().MessageIs(&emptypb.Empty{}))
	require.Equal(t, []byte(stored), op.Metadata.GetValue())
}

func TestArchivedInviteRemainsReadableInHistory(t *testing.T) {
	for _, name := range []protoreflect.FullName{
		"kaname.cloud.iam.v1.UserService.Invite",
		"kaname.cloud.iam.v1.InviteUserRequest",
		"kaname.cloud.iam.v1.InviteUserMetadata",
	} {
		_, err := protoregistry.GlobalFiles.FindDescriptorByName(name)
		require.ErrorIs(t, err, protoregistry.NotFound, "%s", name)
	}

	// Fields 1 and 2 had the opposite order to CreateMembershipMetadata.
	// Field 3 once held the invitation URL.
	const stored = "\x0a\x05usr_a\x12\x05acc_b\x1a\x07old-url"
	const oldType = "type.googleapis.com/kaname.cloud.iam.v1.InviteUserMetadata"
	metadata := &anypb.Any{TypeUrl: oldType, Value: []byte(stored)}
	user := &iamv1.User{Id: "usr_a"}
	response, err := anypb.New(user)
	require.NoError(t, err)
	originalResponse := proto.Clone(response)
	membership, err := anypb.New(&iamv1.Membership{Id: "mbr_c"})
	require.NoError(t, err)
	op := sampleOp()
	op.Done, op.Metadata, op.Response = true, metadata, response

	_, ok := OperationCommandAtAdmission(t.Context(), metadata)
	require.False(t, ok)
	_, ok = ConfirmedOperationResult(domain.ResourceRef{Type: "iam.user", ID: user.Id}, "acc_b", "", metadata, response, user)
	require.False(t, ok)

	entry := HistoryOperationToProto(op)
	require.Equal(t, op.ID, entry.GetId())
	require.True(t, entry.GetDone())
	require.Equal(t, "Invite", entry.GetDescription())
	require.Nil(t, entry.GetMetadata())
	require.True(t, entry.GetResponse().MessageIs(&emptypb.Empty{}))

	ctx := operations.WithPrincipal(t.Context(), op.Principal)
	get, err := PublicOperationHandler(newOwnedOpsRepo(op)).Get(ctx, &operationpb.GetOperationRequest{OperationId: op.ID})
	require.NoError(t, err)
	require.True(t, proto.Equal(AuthorReceipt(op), get))
	_, err = protojson.Marshal(get)
	require.NoError(t, err)

	pending := *op
	pending.Done, pending.Response = false, nil
	require.Equal(t, "Invite", HistoryOperationToProto(&pending).GetDescription())
	wrongResponse := *op
	wrongResponse.Response = membership
	require.Empty(t, HistoryOperationToProto(&wrongResponse).GetDescription())
	wrongType := *op
	wrongType.Metadata = &anypb.Any{TypeUrl: "other.example/kaname.cloud.iam.v1.InviteUserMetadata", Value: []byte(stored)}
	require.Empty(t, HistoryOperationToProto(&wrongType).GetDescription())
	require.Equal(t, oldType, op.Metadata.GetTypeUrl())
	require.Equal(t, []byte(stored), op.Metadata.GetValue())
	require.True(t, proto.Equal(originalResponse, op.Response))
}
