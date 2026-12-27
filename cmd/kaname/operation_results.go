// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Reuse both the actual Get policy and the response formatter. In particular
// Role.Get is decided by the handler and AccessBinding.Get needs additional
// checks after the ordinary resource question. Never call Mutation or List.
func operationResourceGetter(s *services, door *authzguard.OwnDoor) kanamepg.OperationResultReader {
	if s == nil || door == nil {
		return nil
	}
	authorize := door.FreshUnary()
	return func(ctx context.Context, ref domain.ResourceRef) (proto.Message, error) {
		switch ref.Type {
		case "iam.account":
			if s.accountHandler != nil {
				return operationGet(ctx, authorize, iamv1.AccountService_Get_FullMethodName, &iamv1.GetAccountRequest{AccountId: ref.ID}, s.accountHandler.Get)
			}
		case "iam.project":
			if s.projectHandler != nil {
				return operationGet(ctx, authorize, iamv1.ProjectService_Get_FullMethodName, &iamv1.GetProjectRequest{ProjectId: ref.ID}, s.projectHandler.Get)
			}
		case "iam.serviceAccount":
			if s.serviceAccountHandler != nil {
				return operationGet(ctx, authorize, iamv1.ServiceAccountService_Get_FullMethodName, &iamv1.GetServiceAccountRequest{ServiceAccountId: ref.ID}, s.serviceAccountHandler.Get)
			}
		case "iam.user":
			if s.userHandler != nil {
				return operationGet(ctx, authorize, iamv1.UserService_Get_FullMethodName, &iamv1.GetUserRequest{UserId: ref.ID}, s.userHandler.Get)
			}
		case "iam.role":
			if s.roleHandler != nil {
				return operationGet(ctx, authorize, iamv1.RoleService_Get_FullMethodName, &iamv1.GetRoleRequest{RoleId: ref.ID}, s.roleHandler.Get)
			}
		case "iam.accessBinding":
			if s.accessBindingHandler != nil {
				return operationGet(ctx, authorize, iamv1.AccessBindingService_Get_FullMethodName, &iamv1.GetAccessBindingRequest{AccessBindingId: ref.ID}, s.accessBindingHandler.Get)
			}
		case "iam.group":
			if s.groupHandler != nil {
				return operationGet(ctx, authorize, iamv1.GroupService_Get_FullMethodName, &iamv1.GetGroupRequest{GroupId: ref.ID}, s.groupHandler.Get)
			}
		}
		return nil, authzguard.PermissionDenied()
	}
}

func federationOperationResourceGetter(s *services, door *authzguard.OwnDoor) kanamepg.FederationOperationResultReader {
	if s == nil || door == nil || s.accountHandler == nil || s.identityProviderHandler == nil {
		return nil
	}
	authorize := door.FreshUnary()
	return func(ctx context.Context, accountID, providerID string, accountView bool) (proto.Message, error) {
		if accountView {
			return operationGet(ctx, authorize, iamv1.AccountService_Get_FullMethodName, &iamv1.GetAccountRequest{
				AccountId:                accountID,
				IncludeExternalIssuers:   true,
				ExternalIssuerProviderId: providerID,
			}, s.accountHandler.Get)
		}
		return operationGet(ctx, authorize, iamv1.IdentityProviderService_Get_FullMethodName, &iamv1.GetIdentityProviderRequest{
			ProviderId: providerID,
		}, s.identityProviderHandler.Get)
	}
}

func operationGet[T proto.Message, R proto.Message](ctx context.Context, authorize grpc.UnaryServerInterceptor, method string, request T, get func(context.Context, T) (R, error)) (proto.Message, error) {
	result, err := authorize(ctx, request, &grpc.UnaryServerInfo{FullMethod: method}, func(c context.Context, _ any) (any, error) {
		return get(c, request)
	})
	if err != nil {
		return nil, err
	}
	out, ok := result.(R)
	if !ok {
		return nil, status.Error(codes.Unavailable, "resource result unavailable")
	}
	return out, nil
}
