// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const readDoorSession = "hss-0000000000000000a"

type readDoorSnapshot struct {
	t          *testing.T
	object     string
	owner      domain.AccountID
	person     string
	active     bool
	inSnapshot bool
	scope      domain.OperationScope
	sessionErr error
	*grantStore
	steps []string
}

func (s *readDoorSnapshot) WithObjectDecision(_ context.Context, object string, read func(authzguard.RelationChecker, bool) (bool, error)) (bool, error) {
	require.False(s.t, s.inSnapshot)
	require.Equal(s.t, s.object, object)
	s.inSnapshot = true
	defer func() { s.inSnapshot = false }()
	return read(s, s.active)
}

func (s *readDoorSnapshot) OperationSession(_ context.Context, person domain.UserID, session domain.HumanSessionID, issuance string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	require.True(s.t, s.inSnapshot)
	require.Equal(s.t, s.person, string(person))
	require.Equal(s.t, readDoorSession, string(session))
	require.Empty(s.t, issuance)
	s.steps = append(s.steps, "session")
	return session, s.scope, s.sessionErr == nil, s.sessionErr
}

func (s *readDoorSnapshot) ObjectAccount(object string) domain.AccountID {
	require.True(s.t, s.inSnapshot)
	require.Equal(s.t, s.object, object)
	s.steps = append(s.steps, "owner")
	return s.owner
}

func (s *readDoorSnapshot) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	require.True(s.t, s.inSnapshot)
	s.steps = append(s.steps, relation)
	return s.grantStore.Check(ctx, subject, relation, object)
}

func invokeReadDoorWithSession(person string, door grpc.UnaryServerInterceptor, info *grpc.UnaryServerInfo, req any, handler grpc.UnaryHandler) error {
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		principalwire.MetaPrincipalType, "user",
		principalwire.MetaPrincipalID, person,
		edgecredential.MetaSessionID, readDoorSession,
	))
	chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary(), door)
	for i := len(chain) - 1; i >= 0; i-- {
		interceptor, next := chain[i], handler
		handler = func(ctx context.Context, req any) (any, error) {
			return interceptor(ctx, req, info, next)
		}
	}
	_, err := handler(ctx, req)
	return err
}

func TestOwnDoorChecksPointReadLoginOnTheDecisionSnapshot(t *testing.T) {
	const (
		accountA = "acc00000000000000001"
		accountB = "acc00000000000000002"
		group    = "grp00000000000000001"
		bot      = "sva00000000000000001"
		member   = "mbr-0123456789abcdef0"
		binding  = "acb00000000000000001"
	)
	for _, rpc := range []struct {
		method, object, relation string
		request                  any
		miss                     string
	}{
		{iamv1.AccessBindingService_Get_FullMethodName, "iam_access_binding:" + binding, "v_get", &iamv1.GetAccessBindingRequest{AccessBindingId: binding}, "AccessBinding " + binding + " not found"},
		{iamv1.AccessBindingService_ListByScope_FullMethodName, "project:" + victimProject, "viewer", &iamv1.ListAccessBindingsByScopeRequest{
			ScopeType: "iam.project", ScopeId: victimProject, ResourceType: "account", ResourceId: accountB,
		}, "permission denied"},
		{iamv1.AccessBindingService_ListAssignableRoles_FullMethodName, "project:" + victimProject, "viewer", &iamv1.ListAssignableRolesRequest{
			ScopeType: "iam.project", ScopeId: victimProject, ResourceType: "account", ResourceId: accountB,
		}, "permission denied"},
		{iamv1.AccessBindingService_ListByAccount_FullMethodName, "account:" + accountA, "v_list", &iamv1.ListAccessBindingsByAccountRequest{AccountId: accountA}, "permission denied"},
		{iamv1.AccountService_Get_FullMethodName, "account:" + accountA, "v_get", &iamv1.GetAccountRequest{AccountId: accountA}, "Account " + accountA + " not found"},
		{iamv1.GroupService_Get_FullMethodName, "iam_group:" + group, "v_get", &iamv1.GetGroupRequest{GroupId: group}, "Group " + group + " not found"},
		{iamv1.GroupService_ListMembers_FullMethodName, "iam_group:" + group, "v_list", &iamv1.ListGroupMembersRequest{GroupId: group}, "permission denied"},
		{iamv1.ServiceAccountService_Get_FullMethodName, "iam_service_account:" + bot, "v_get", &iamv1.GetServiceAccountRequest{ServiceAccountId: bot}, "ServiceAccount " + bot + " not found"},
		{iamv1.ProjectService_Get_FullMethodName, "project:" + victimProject, "v_get", &iamv1.GetProjectRequest{ProjectId: victimProject}, "Project " + victimProject + " not found"},
		{iamv1.UserService_Get_FullMethodName, "iam_user:" + ownerUser, "v_get", &iamv1.GetUserRequest{UserId: ownerUser}, "User " + ownerUser + " not found"},
		{iamv1.UserService_GetByMembership_FullMethodName, "membership:" + member, "profile_reader", &iamv1.GetUserByMembershipRequest{MembershipId: member}, "not found"},
		{iamv1.MembershipService_Get_FullMethodName, "account:" + accountA, "viewer", &iamv1.GetMembershipRequest{AccountId: accountA, MembershipId: member}, "permission denied"},
	} {
		t.Run(strings.TrimPrefix(rpc.method, "/kaname.cloud.iam.v1."), func(t *testing.T) {
			person, other := strangerUser, strangerUser
			owner := domain.AccountID(accountA)
			scopeOrder := []string{"session", "owner"}
			if rpc.method == iamv1.UserService_Get_FullMethodName {
				person, owner = ownerUser, ""
				scopeOrder = []string{"session"}
			}
			denial := codes.NotFound
			if rpc.miss == "permission denied" {
				denial = codes.PermissionDenied
			}
			scoped := domain.OperationScope{AccountID: accountA}
			outside := domain.OperationScope{AccountID: accountB}
			global := domain.OperationScope{Global: true}

			run := func(t *testing.T, who string, scope domain.OperationScope, active bool, sessionErr error, code codes.Code, wantSteps []string) error {
				t.Helper()
				subject := "user:" + who
				store := &grantStore{allow: map[string]bool{
					subject + "|" + rpc.relation + "|" + rpc.object:         true,
					subject + "|system_admin|" + authzguard.ClusterObject(): true,
				}}
				snapshot := &readDoorSnapshot{
					t: t, person: who, object: rpc.object, owner: owner, active: active,
					scope: scope, sessionErr: sessionErr, grantStore: store,
				}
				outer := &grantStore{}
				door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: outer, ObjectDecisions: snapshot})
				require.NoError(t, err)
				hit := false
				err = invokeReadDoorWithSession(who, door.Unary(), &grpc.UnaryServerInfo{FullMethod: rpc.method}, rpc.request, reached(&hit))
				require.Equal(t, code, status.Code(err))
				require.Equal(t, code == codes.OK, hit)
				require.Equal(t, wantSteps, snapshot.steps)
				require.Empty(t, outer.asked)
				if code == denial {
					require.Equal(t, rpc.miss, status.Convert(err).Message())
				}
				return err
			}

			t.Run("in-scope", func(t *testing.T) {
				run(t, person, scoped, true, nil, codes.OK, append(scopeOrder, rpc.relation))
			})
			t.Run("global", func(t *testing.T) {
				run(t, other, global, true, nil, codes.OK, []string{"session", rpc.relation})
			})
			t.Run("out-of-scope", func(t *testing.T) {
				run(t, other, outside, true, nil, denial, scopeOrder)
			})
			t.Run("missing", func(t *testing.T) {
				run(t, person, scoped, false, nil, denial, []string{"session"})
			})
			t.Run("session-unavailable", func(t *testing.T) {
				outage := errors.New("snapshot unavailable")
				existing := run(t, person, scoped, true, outage, codes.Unavailable, []string{"session"})
				missing := run(t, person, scoped, false, outage, codes.Unavailable, []string{"session"})
				require.Equal(t, status.Convert(existing).Proto(), status.Convert(missing).Proto())
			})
		})
	}
}
