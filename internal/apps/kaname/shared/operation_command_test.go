// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOperationCommand_AllDeclaredMetadata(t *testing.T) {
	for name := range operationKinds {
		t.Run(name, func(t *testing.T) {
			typ, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("kaname.cloud.iam.v1." + name))
			require.NoError(t, err)
			m := typ.New()
			fs := m.Descriptor().Fields()
			for i := 0; i < fs.Len(); i++ {
				f := fs.Get(i)
				if f.Kind() == protoreflect.StringKind && !f.IsList() {
					m.Set(f, protoreflect.ValueOfString(string(f.Name())))
				}
			}
			raw, err := anypb.New(m.Interface())
			require.NoError(t, err)
			parent := domain.ResourceRef{Type: "iam.account", ID: "account_id"}
			command, ok := OperationCommandAtAdmission(WithOperationParent(context.Background(), parent), raw)
			require.True(t, ok)
			require.Equal(t, name, command.Metadata)
			require.NotEmpty(t, command.Object.ID)
			require.NotEmpty(t, command.Object.Type)
			if command.Object.Type == "iam.user" {
				require.Equal(t, "user_id", command.Object.ID)
			}
			if command.Object.Type == "iam.cluster" {
				require.Equal(t, domain.ClusterSingletonID, command.Object.ID)
			}
		})
	}
}

func TestOperationCommand_UsesAuthoritativeCoordinate(t *testing.T) {
	account := domain.ResourceRef{Type: "iam.account", ID: "a"}
	project := domain.ResourceRef{Type: "iam.project", ID: "p"}
	user := domain.ResourceRef{Type: "iam.user", ID: "u"}
	binding := domain.ResourceRef{Type: "iam.accessBinding", ID: "b"}
	role := domain.ResourceRef{Type: "iam.role", ID: "r"}
	cluster := domain.ResourceRef{Type: "iam.cluster", ID: domain.ClusterSingletonID}
	empty := domain.ResourceRef{}
	for _, tc := range []struct {
		meta                     proto.Message
		supplied, object, parent domain.ResourceRef
	}{
		{&iamv1.UpdateUserMetadata{UserId: "u", AccountId: "historical"}, empty, user, empty},
		{&iamv1.InviteUserMetadata{UserId: "provisional", AccountId: "a"}, empty, account, empty},
		{&iamv1.CreateMembershipMetadata{UserId: "provisional", AccountId: "a"}, empty, account, empty},
		{&iamv1.CreateProjectMetadata{ProjectId: "p", AccountId: "a"}, empty, project, account},
		{&iamv1.CreateAccountMetadata{AccountId: "a"}, empty, account, cluster},
		{&iamv1.CreateRoleMetadata{RoleId: "r"}, OperationRoleParent(domain.Role{ProjectID: "p"}), role, project},
		{&iamv1.CreateRoleMetadata{RoleId: "r"}, OperationRoleParent(domain.Role{ClusterID: domain.ClusterSingletonID}), role, cluster},
		{&iamv1.CreateRoleMetadata{RoleId: "r"}, OperationRoleParent(domain.Role{ProjectID: "p", AccountID: "a"}), empty, empty},
		{&iamv1.CreateAccessBindingMetadata{AccessBindingId: "b"}, project, binding, project},
		{&iamv1.CreateAccessBindingMetadata{AccessBindingId: "b", AccountId: "a"}, account, binding, account},
		{&iamv1.CreateAccessBindingMetadata{AccessBindingId: "b", AccountId: "a"}, project, empty, empty},
		{&iamv1.CreateAccessBindingMetadata{AccessBindingId: "b"}, empty, empty, empty},
		{&iamv1.CreateProjectMetadata{ProjectId: "p"}, account, empty, empty},
		{&iamv1.DeleteGroupMetadata{}, empty, empty, empty},
		{&iamv1.Project{Id: "p"}, account, empty, empty},
	} {
		raw, err := anypb.New(tc.meta)
		require.NoError(t, err)
		c, ok := OperationCommandAtAdmission(WithOperationParent(context.Background(), tc.supplied), raw)
		require.Equal(t, tc.object != empty, ok, "%T", tc.meta)
		require.Equal(t, tc.object, c.Object, "%T", tc.meta)
		require.Equal(t, tc.parent, c.Parent, "%T", tc.meta)
	}
	for _, raw := range []*anypb.Any{nil, {TypeUrl: iamOperationTypePrefix + "CreateAccountMetadata", Value: []byte{0xff}}} {
		_, ok := OperationCommandAtAdmission(context.Background(), raw)
		require.False(t, ok)
	}
}
