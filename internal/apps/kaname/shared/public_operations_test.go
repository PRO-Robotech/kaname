// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"testing"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestOperationGet_CredentialReceiptSurvivesOldRowsWithoutOneTimeFields(t *testing.T) {
	key := &iamv1.ServiceAccountOAuthClient{Id: "kid", SvaId: "sa"}
	token := &iamv1.UserOAuthClient{Id: "tid", UserId: "owner"}
	client := &iamv1.InteractiveClient{Id: "client"}
	for _, tc := range []struct {
		name                 string
		meta, stored, public proto.Message
	}{
		{"sa", &iamv1.IssueSAKeyMetadata{KeyId: "kid", ServiceAccountId: "sa"},
			&iamv1.IssueSAKeyResponse{Key: key, KeyId: "kid", ClientId: "kid", PrivateKeyPem: "unit-private", Secret: "unit-basic", ClientSecret: "unit-legacy", PublicKeyPem: "public"},
			&iamv1.IssueSAKeyResponse{Key: key, KeyId: "kid", ClientId: "kid", PublicKeyPem: "public"}},
		{"user", &iamv1.IssueUserTokenMetadata{KeyId: "tid", UserId: "owner"},
			&iamv1.IssueUserTokenResponse{Token: token, KeyId: "tid", ClientId: "tid", Secret: "unit-basic", PrivateKeyPem: "unit-private"},
			&iamv1.IssueUserTokenResponse{Token: token, KeyId: "tid", ClientId: "tid"}},
		{"client", &iamv1.CreateInteractiveClientMetadata{InteractiveClientId: "client"},
			&iamv1.CreateInteractiveClientResponse{InteractiveClient: client, ClientSecret: "unit-client-secret"},
			&iamv1.CreateInteractiveClientResponse{InteractiveClient: client}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := sampleOp()
			op.Done = true
			var err error
			op.Metadata, err = anypb.New(tc.meta)
			if err != nil {
				t.Fatal(err)
			}
			op.Response, err = anypb.New(tc.stored)
			if err != nil {
				t.Fatal(err)
			}
			// Unknown data from a different producer must not ride in the Any.
			op.Response.Value = append(op.Response.Value, 0xa0, 0x06, 0x01)
			prior := proto.Clone(op.Response)
			repo := newOwnedOpsRepo(op)
			h := PublicOperationHandler(repo)
			ctx := operations.WithPrincipal(context.Background(), op.Principal)
			for i := 0; i < 2; i++ {
				got, err := h.Get(ctx, &operationpb.GetOperationRequest{OperationId: op.ID})
				if err != nil || !got.GetDone() || got.GetResponse() == nil {
					t.Fatal("missing receipt")
				}
				public, err := got.GetResponse().UnmarshalNew()
				if err != nil || !proto.Equal(public, tc.public) {
					t.Fatal("unexpected fields in public response")
				}
			}
			if !proto.Equal(op.Response, prior) {
				t.Fatal("source row was changed by reading")
			}
			op.Response.Value = []byte{0xff}
			got, err := h.Get(ctx, &operationpb.GetOperationRequest{OperationId: op.ID})
			if err != nil || !proto.Equal(got, AuthorReceipt(op)) {
				t.Fatal("malformed payload did not fall back to receipt")
			}
		})
	}
}

func TestOperationGet_UntrustedTargetDoesNotExposeDetails(t *testing.T) {
	op := sampleOp()
	op.Done = true
	op.Description = "internal description"
	var err error
	op.Metadata, err = anypb.New(&iamv1.IssueUserTokenMetadata{UserId: "user", KeyId: "a"})
	if err != nil {
		t.Fatal(err)
	}
	op.Response, err = anypb.New(&iamv1.IssueUserTokenResponse{KeyId: "a", ClientId: "a", Token: &iamv1.UserOAuthClient{Id: "a", UserId: "other"}})
	if err != nil {
		t.Fatal(err)
	}
	h := PublicOperationHandler(newOwnedOpsRepo(op))
	ctx := operations.WithPrincipal(context.Background(), op.Principal)
	got, err := h.Get(ctx, &operationpb.GetOperationRequest{OperationId: op.ID})
	if err != nil || !proto.Equal(got, AuthorReceipt(op)) || !got.GetResponse().MessageIs(&emptypb.Empty{}) {
		t.Fatal("mismatched target exposed")
	}
}

func TestOperationCancel_ForeignAndMissingAreIndistinguishable(t *testing.T) {
	op := sampleOp()
	op.Description = "internal description"
	var err error
	op.Metadata, err = anypb.New(&iamv1.UpdateProjectMetadata{ProjectId: "project"})
	if err != nil {
		t.Fatal(err)
	}
	repo := newOwnedOpsRepo(op)
	h := PublicOperationHandler(repo)
	other := operations.WithPrincipal(context.Background(), operations.Principal{Type: "user", ID: "other"})
	for _, id := range []string{op.ID, "missing"} {
		get, err := h.Get(other, &operationpb.GetOperationRequest{OperationId: id})
		if get != nil || status.Code(err) != codes.NotFound {
			t.Fatal("foreign get disclosed existence")
		}
		cancel, err := h.Cancel(other, &operationpb.CancelOperationRequest{OperationId: id})
		if cancel != nil || status.Code(err) != codes.NotFound || len(repo.cancelled) != 0 {
			t.Fatal("foreign cancel changed state or disclosed existence")
		}
	}
	ctx := operations.WithPrincipal(context.Background(), op.Principal)
	got, err := h.Cancel(ctx, &operationpb.CancelOperationRequest{OperationId: op.ID})
	if err != nil || !repo.cancelled[op.ID] || !proto.Equal(got, AuthorReceipt(op)) {
		t.Fatal("owner did not receive a minimal cancel receipt")
	}
}

type cancelOutcomeRepo struct {
	*ownedOpsRepo
}

func (r cancelOutcomeRepo) CancelOwned(_ context.Context, id string, _ operations.Owner) (*operations.Operation, error) {
	switch id {
	case "busy":
		return nil, status.Error(codes.Unavailable, "private test detail")
	case "internal":
		return nil, errors.New("private test detail")
	case "terminal":
		return nil, operations.ErrAlreadyDone
	default:
		return nil, operations.ErrNotFound
	}
}

func TestOperationCancelPublicOutcome(t *testing.T) {
	op := sampleOp()
	h := PublicOperationHandler(cancelOutcomeRepo{newOwnedOpsRepo(op)})
	ctx := operations.WithPrincipal(t.Context(), op.Principal)
	for _, tc := range []struct {
		id      string
		code    codes.Code
		message string
	}{
		{"busy", codes.Unavailable, "operation cancellation unavailable"},
		{"internal", codes.Internal, "operation cancel failed"},
		{"terminal", codes.FailedPrecondition, ""},
		{"missing", codes.NotFound, ""},
	} {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()
			for range 20 {
				got, err := h.Cancel(ctx, &operationpb.CancelOperationRequest{OperationId: tc.id})
				if got != nil || status.Code(err) != tc.code {
					t.Fatalf("cancel returned a receipt or wrong code %v", status.Code(err))
				}
				if detail := status.Convert(err); len(detail.Details()) != 0 || tc.message != "" && detail.Message() != tc.message {
					t.Fatal("unexpected public failure details")
				}
			}
		})
	}
}
