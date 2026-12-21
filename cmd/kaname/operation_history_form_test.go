// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	authzv1 "github.com/PRO-Robotech/corelib/api/corelib/authz/v1"
	"github.com/PRO-Robotech/corelib/authz/catalogderive"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
)

// kaname#1248 moved exactly these seven entries from the single-relation door
// into the owning handler. Count one only after checking both sources and
// exercising both modes of that handler, including its closed default.
func formProbeOperationLists(t *testing.T) []formProbeVerb {
	t.Helper()
	raw, err := os.ReadFile(formProbeCatalogPath)
	require.NoError(t, err)
	var rows []formProbeCatalogRow
	require.NoError(t, json.Unmarshal(raw, &rows))
	public := formProbePublicMethods(t)
	catalog := map[string]formProbeCatalogRow{}
	for _, r := range rows {
		method := "/" + r.FQN
		if _, ok := public[method]; ok && strings.HasSuffix(method, "/ListOperations") {
			require.NotContains(t, catalog, method)
			catalog[method] = r
		}
	}
	require.Len(t, catalog, 7)
	return []formProbeVerb{
		operationListForm(t, catalog, "Account", "account", "account_id", new(account.Handler).ListOperations),
		operationListForm(t, catalog, "Project", "project", "project_id", new(project.Handler).ListOperations),
		operationListForm(t, catalog, "User", "iam_user", "user_id", new(user.Handler).ListOperations),
		operationListForm(t, catalog, "ServiceAccount", "iam_service_account", "service_account_id", new(service_account.Handler).ListOperations),
		operationListForm(t, catalog, "Role", "iam_role", "role_id", new(role.Handler).ListOperations),
		operationListForm(t, catalog, "AccessBinding", "iam_access_binding", "access_binding_id", new(access_binding.Handler).ListOperations),
		operationListForm(t, catalog, "Group", "iam_group", "group_id", new(group.Handler).ListOperations),
	}
}

func operationListForm[T proto.Message, R any](t *testing.T, catalog map[string]formProbeCatalogRow, service, kind, field string, call func(context.Context, T) (R, error)) formProbeVerb {
	t.Helper()
	name := "kaname.cloud.iam.v1." + service + "Service"
	method := "/" + name + "/ListOperations"
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name))
	require.NoError(t, err)
	md := desc.(protoreflect.ServiceDescriptor).Methods().ByName("ListOperations")
	require.NotNil(t, md)
	a := catalogderive.AnnotationsOf(md)
	require.True(t, a.ScopeFiltered && !a.Exempt())
	require.Equal(t, "1", proto.GetExtension(md.Options(), authzv1.E_RequiredAcrMin))
	row := catalog[method]
	require.True(t, row.ScopeFiltered)
	require.Equal(t, a.Permission, row.Permission)
	require.Empty(t, row.RequiredRelation)
	require.Empty(t, row.ScopeExtractor)
	require.Empty(t, a.RequiredRelation+a.ScopeObjectType+a.ScopeFromRequestField+a.ScopeObjectTypeFromRequest)
	form := formProbeKinds[kind]
	for _, history := range []bool{false, true} {
		check := func(id string) error {
			t.Helper()
			raw, ok := formProbeRequest(method, field, id)
			require.True(t, ok)
			req := raw.(T)
			msg := req.ProtoReflect()
			flag := msg.Descriptor().Fields().ByName("all_authors")
			require.NotNil(t, flag)
			msg.Set(flag, protoreflect.ValueOfBool(history))
			_, err := call(t.Context(), req)
			return err
		}
		bad := formProbeMalformed(kind)
		for _, id := range []string{bad, ""} {
			err := check(id)
			require.Equal(t, codes.InvalidArgument, status.Code(err), "%s %q: %v", method, id, err)
			require.Equal(t, "invalid "+form.name+" id '"+id+"'", status.Convert(err).Message())
		}
		require.Equal(t, codes.Unavailable, status.Code(check(formProbeWellFormed(form.prefix))), method)
	}
	return formProbeVerb{method: method, kind: kind, field: field}
}
