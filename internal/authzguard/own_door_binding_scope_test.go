// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOwnDoorBindingScopeUsesTheRequestedCoordinate(t *testing.T) {
	const question = "user:" + ownerUser + "|viewer|project:" + homeProject
	for _, tt := range []struct {
		name, method string
		req          any
	}{
		{"list/dotted", iamv1.AccessBindingService_ListByScope_FullMethodName, &iamv1.ListAccessBindingsByScopeRequest{ScopeType: "iam.project", ScopeId: homeProject}},
		{"list/legacy", iamv1.AccessBindingService_ListByScope_FullMethodName, &iamv1.ListAccessBindingsByScopeRequest{ResourceType: "project", ResourceId: homeProject}},
		{"assignable/dotted", iamv1.AccessBindingService_ListAssignableRoles_FullMethodName, &iamv1.ListAssignableRolesRequest{ScopeType: "iam.project", ScopeId: homeProject}},
		{"assignable/legacy", iamv1.AccessBindingService_ListAssignableRoles_FullMethodName, &iamv1.ListAssignableRolesRequest{ResourceType: "project", ResourceId: homeProject}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &grantStore{allow: map[string]bool{question: true}}
			hit := false
			info := &grpc.UnaryServerInfo{FullMethod: tt.method}
			_, err := doorUnder(t, store)(tenantCtx(ownerUser), tt.req, info, reached(&hit))
			require.NoError(t, err)
			require.True(t, hit)
			require.Equal(t, []string{question}, store.asked)
		})
	}

	store := &grantStore{allow: map[string]bool{question: true}}
	hit := false
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.AccessBindingService_ListByScope_FullMethodName}
	_, err := doorUnder(t, store)(tenantCtx(ownerUser), &iamv1.ListAccessBindingsByScopeRequest{
		ScopeType: "iam.folder", ScopeId: "folder", ResourceType: "project", ResourceId: homeProject,
	}, info, reached(&hit))
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, `Illegal argument scopeType "iam.folder"`, status.Convert(err).Message())
	require.False(t, hit)
	require.Empty(t, store.asked)
}
