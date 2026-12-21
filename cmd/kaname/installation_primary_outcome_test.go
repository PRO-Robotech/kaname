// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// The public response proves that the actor could read the outcome. Only
// the independent, read-only PRIMARY observer can prove the full stored
// metadata. Never route a stored response back through a public request.
func (f *installationNativeWorld) ridPrimaryOutcome(t *testing.T, ctx context.Context, receipt ridLifecycleOperation, kind, actor string) ridLifecycleOperation {
	t.Helper()
	require.True(t, receipt.Done)
	require.True(t, ids.IsValid(receipt.ID, domain.PrefixOperationIAM))
	op, err := operations.NewRepo(f.given.pool, "kaname").Get(ctx, receipt.ID)
	require.NoError(t, err)
	require.Equal(t, receipt.ID, op.ID)
	require.True(t, op.Done)
	require.Equal(t, kind, op.Principal.Type)
	require.Equal(t, actor, op.Principal.ID)
	require.NotNil(t, op.Metadata)
	hidden := len(receipt.Metadata) == 0 || string(receipt.Metadata) == "null"
	if receipt.Error != nil {
		require.NotNil(t, op.Error)
		require.Nil(t, op.Response)
		require.NotZero(t, receipt.Error.Code)
		require.EqualValues(t, op.Error.Code, receipt.Error.Code)
		require.Empty(t, receipt.Error.Message)
		require.Empty(t, receipt.Error.Details)
		require.Empty(t, receipt.Response)
		require.True(t, hidden)
		return rid05LifecycleOperation(t, op)
	}
	require.Nil(t, op.Error)
	require.NotNil(t, op.Response)
	// Only these setup commands can be compared through this helper.
	// Credential issuance and its single-use response are excluded.
	switch op.Response.MessageName() {
	case "kaname.cloud.iam.v1.AccessBinding", "kaname.cloud.iam.v1.Role", "kaname.cloud.iam.v1.ServiceAccount",
		"kaname.cloud.iam.v1.Group", "kaname.cloud.iam.v1.Project", "kaname.cloud.iam.v1.Account",
		"kaname.cloud.iam.v1.Membership", "kaname.cloud.iam.v1.User", "kaname.cloud.iam.v1.ApplyCatalogPublicationResponse",
		"kaname.cloud.iam.v1.GrantDelegation":
	default:
		t.Fatal("unexpected setup command response")
	}
	var visible anypb.Any
	require.NoError(t, protojson.Unmarshal(receipt.Response, &visible))
	if visible.MessageIs(&emptypb.Empty{}) {
		require.NoError(t, visible.UnmarshalTo(&emptypb.Empty{}))
		require.True(t, hidden)
	} else {
		require.Equal(t, "user", kind)
		require.False(t, hidden)
		require.False(t, op.Response.MessageIs(&iamv1.GrantDelegation{}))
		require.False(t, op.Response.MessageIs(&iamv1.Membership{}))
		require.False(t, op.Response.MessageIs(&iamv1.ApplyCatalogPublicationResponse{}))
		got, err := visible.UnmarshalNew()
		require.NoError(t, err)
		stored, err := op.Response.UnmarshalNew()
		require.NoError(t, err)
		require.True(t, proto.Equal(stored, got), "visible object must match the committed result")
		var meta anypb.Any
		require.NoError(t, protojson.Unmarshal(receipt.Metadata, &meta))
		require.Equal(t, op.Metadata.TypeUrl, meta.TypeUrl)
	}
	return rid05LifecycleOperation(t, op)
}

func (f *installationNativeWorld) ridOperatorPrimary(t *testing.T, receipt ridLifecycleOperation) ridLifecycleOperation {
	t.Helper()
	return f.ridPrimaryOutcome(t, f.given.ctx, receipt, "user", f.operator.UserID())
}

func (f *installationNativeWorld) ridOperatorID(t *testing.T, receipt ridLifecycleOperation) string {
	t.Helper()
	return ridResponseID(t, f.ridOperatorPrimary(t, receipt))
}

func (f *installationNativeWorld) requireRIDGranteeCreation(t *testing.T, creation installruntime.GranteeCreation, account string) {
	t.Helper()
	stored := f.ridOperatorPrimary(t, creation.Operation)
	require.Equal(t, creation.RecipientID, ridResponseID(t, stored))
	var payload anypb.Any
	require.NoError(t, protojson.Unmarshal(stored.Metadata, &payload))
	var current iamv1.CreateServiceAccountMetadata
	require.NoError(t, payload.UnmarshalTo(&current))
	require.Equal(t, account, current.AccountId)
	require.Equal(t, creation.RecipientID, current.ServiceAccountId)
	if creation.PreviousOperationID == "" {
		return
	}
	require.NotEqual(t, creation.ID, creation.PreviousOperationID)
	previous, err := operations.NewRepo(f.given.pool, "kaname").Get(f.given.ctx, creation.PreviousOperationID)
	require.NoError(t, err)
	require.True(t, previous.Done)
	require.Equal(t, "user", previous.Principal.Type)
	require.Equal(t, f.operator.UserID(), previous.Principal.ID)
	require.NotNil(t, previous.Error)
	require.EqualValues(t, codes.Aborted, previous.Error.Code)
	require.Equal(t, iamerr.SerializationConflictTerminalText, previous.Error.Message)
	require.Empty(t, previous.Error.Details)
	require.Nil(t, previous.Response)
	require.NotNil(t, previous.Metadata)
	var original iamv1.CreateServiceAccountMetadata
	require.NoError(t, previous.Metadata.UnmarshalTo(&original))
	require.Equal(t, account, original.AccountId)
	require.True(t, ids.IsValid(original.ServiceAccountId, domain.PrefixServiceAccount))
	require.NotEqual(t, creation.RecipientID, original.ServiceAccountId)
}
