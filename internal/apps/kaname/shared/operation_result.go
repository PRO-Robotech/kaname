// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

var resultResourceTypes = map[string]struct{ message, field string }{
	"iam.project":        {"Project", "project_id"},
	"iam.account":        {"Account", "account_id"},
	"iam.user":           {"User", "user_id"},
	"iam.group":          {"Group", "group_id"},
	"iam.role":           {"Role", "role_id"},
	"iam.accessBinding":  {"AccessBinding", "access_binding_id"},
	"iam.serviceAccount": {"ServiceAccount", "service_account_id"},
}

// ConfirmedOperationResult never substitutes a later state for the result
// of the command. The only snapshot it can return is the exact current,
// authorized representation. Unrelated subresources need separate proofs.
func ConfirmedOperationResult(target domain.ResourceRef, account, project string, metadata, response *anypb.Any, current proto.Message) (*operations.Operation, bool) {
	spec, known := resultResourceTypes[target.Type]
	kind, ok := knownOperationKind(metadata, response)
	if !known || !ok || kind.response != spec.message || response == nil || current == nil || target.ID == "" {
		return nil, false
	}
	id, ok := current.(interface{ GetId() string })
	if !ok || id.GetId() != target.ID {
		return nil, false
	}
	parent := domain.ResourceRef{Type: domain.ScopeTypeClusterDotted, ID: domain.ClusterSingletonID}
	if project != "" && target.Type != "iam.project" {
		parent = domain.ResourceRef{Type: "iam.project", ID: project}
	} else if account != "" && target.Type != "iam.account" {
		parent = domain.ResourceRef{Type: "iam.account", ID: account}
	}
	cmd, valid := OperationCommandAtAdmission(WithOperationParent(context.Background(), parent), metadata)
	if !valid || cmd.Object != target || cmd.Mirror || (cmd.Parent != (domain.ResourceRef{}) && cmd.Parent != parent) {
		return nil, false
	}
	stored, err := response.UnmarshalNew()
	if err != nil || !proto.Equal(stored, current) {
		return nil, false
	}
	source, err := metadata.UnmarshalNew()
	if err != nil {
		return nil, false
	}
	original := source.ProtoReflect()
	field := original.Descriptor().Fields().ByName(protoreflect.Name(spec.field))
	if field == nil || field.Kind() != protoreflect.StringKind || original.Get(field).String() != target.ID {
		return nil, false
	}
	// Build metadata explicitly. Do not copy e.g. a legacy user account,
	// a new default project ID, an affected member or any other subject.
	safe := original.New()
	safe.Set(field, protoreflect.ValueOfString(target.ID))
	if target.Type != "iam.user" && target.Type != "iam.account" && account != "" {
		if f := original.Descriptor().Fields().ByName("account_id"); f != nil && original.Has(f) {
			if original.Get(f).String() != account {
				return nil, false
			}
			if visible, ok := current.(interface{ GetAccountId() string }); ok && visible.GetAccountId() == account {
				safe.Set(f, protoreflect.ValueOfString(account))
			}
		}
	}
	meta, err := anypb.New(safe.Interface())
	if err != nil {
		return nil, false
	}
	data, err := anypb.New(current)
	if err != nil {
		return nil, false
	}
	return &operations.Operation{Done: true, Metadata: meta, Response: data}, true
}
