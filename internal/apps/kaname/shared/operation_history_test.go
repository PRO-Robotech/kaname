// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"testing"
	"time"

	apiv1 "github.com/PRO-Robotech/corelib/api/corelib/api/v1"
	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// OH-15. Check both directions so an added RPC, removed RPC or changed
// response cannot silently acquire the history label of an existing kind.
func TestHistoryOperation_AllDeclaredMethods(t *testing.T) {
	expected := map[string]string{}
	for meta, kind := range operationKinds {
		for _, service := range []string{kind.service, kind.secondService} {
			if service == "" {
				continue
			}
			method := service + "." + kind.action
			if _, exists := expected[method]; exists {
				t.Fatalf("duplicate method %s", method)
			}
			expected[method] = meta
		}
	}
	seen := 0
	protoregistry.GlobalFiles.RangeFilesByPackage("kaname.cloud.iam.v1", func(file protoreflect.FileDescriptor) bool {
		for i := 0; i < file.Services().Len(); i++ {
			svc := file.Services().Get(i)
			for j := 0; j < svc.Methods().Len(); j++ {
				m := svc.Methods().Get(j)
				if m.Output().FullName() != "corelib.operation.Operation" {
					continue
				}
				seen++
				name := string(svc.Name()) + "." + string(m.Name())
				info, ok := proto.GetExtension(m.Options(), apiv1.E_Operation).(*apiv1.Operation)
				meta, registered := expected[name]
				if !ok || !registered || info.GetMetadata() != meta || info.GetResponse() != operationKinds[meta].response {
					t.Errorf("no matching operation contract for %s", name)
				}
				delete(expected, name)
			}
		}
		return true
	})
	if len(expected) != 0 || seen == 0 {
		t.Fatalf("%d RPCs checked, unexplained entries %v", seen, expected)
	}
	t.Logf("%d RPCs, %d distinct operation types", seen, len(operationKinds))
}

func TestHistoryOperation_OnlyPublicOutcome(t *testing.T) {
	instant := time.Unix(1700000000, 1234).UTC()
	metadata, err := anypb.New(&iamv1.IssueSAKeyMetadata{KeyId: "private-id"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := anypb.New(&iamv1.IssueSAKeyResponse{PrivateKeyPem: "unit-private", Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := anypb.New(&emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		done    bool
		failure *rpcstatus.Status
		code    codes.Code
	}{
		{"pending", false, nil, codes.OK},
		{"success", true, nil, codes.OK},
		{"denial", true, &rpcstatus.Status{Code: int32(codes.PermissionDenied), Message: "private text", Details: []*anypb.Any{body}}, codes.PermissionDenied},
		{"invalid status", true, &rpcstatus.Status{Code: 12345, Message: "private text"}, codes.Unknown},
		{"zero status on error", true, &rpcstatus.Status{}, codes.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := &operations.Operation{ID: "iop00000000000000001", Done: tc.done, CreatedAt: instant, ModifiedAt: instant, CreatedBy: "private-user",
				Principal: operations.Principal{Type: "user", ID: "private-user", DisplayName: "private-name"}, Description: "private-description", Metadata: metadata, Response: body, Error: tc.failure}
			want := &operationpb.Operation{Id: op.ID, Done: tc.done}
			if tc.code != codes.OK {
				want.Result = &operationpb.Operation_Error{Error: &rpcstatus.Status{Code: int32(tc.code)}}
			} else if tc.done {
				want.Result = &operationpb.Operation_Response{Response: empty}
			}
			if !proto.Equal(AuthorReceipt(op), want) {
				t.Fatal("author receipt leaked or lost fields")
			}
			want.CreatedAt = TimestampProto(instant)
			want.ModifiedAt = TimestampProto(instant)
			want.Description = "Issue"
			if !proto.Equal(HistoryOperationToProto(op), want) {
				t.Fatal("history entry leaked or lost fields")
			}
			if op.Response != body || op.Metadata != metadata || op.Error != tc.failure {
				t.Fatal("history mutated the source")
			}
		})
	}
}

func TestHistoryOperation_UnknownOrMismatchedShapeOmitsAction(t *testing.T) {
	for _, meta := range []string{"", "type.googleapis.com/other.IssueSAKeyMetadata", "external/kaname.cloud.iam.v1.IssueSAKeyMetadata", iamOperationTypePrefix + "UnreviewedMetadata", iamOperationTypePrefix + "IssueSAKeyMetadata"} {
		op := &operations.Operation{Done: true, Description: "private-text", Metadata: &anypb.Any{TypeUrl: meta}}
		if meta == iamOperationTypePrefix+"IssueSAKeyMetadata" {
			op.Response = &anypb.Any{TypeUrl: iamOperationTypePrefix + "Project"}
		}
		got := HistoryOperationToProto(op)
		if got.GetDescription() != "" || got.GetMetadata() != nil || !got.GetResponse().MessageIs(&emptypb.Empty{}) {
			t.Fatal("unreviewed or inconsistent action exposed")
		}
	}
}
