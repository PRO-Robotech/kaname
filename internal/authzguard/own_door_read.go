// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// allowsReadLogin resolves the login on the decision snapshot so session
// failures take precedence over target liveness for point reads.
func (a checkAdapter) allowsReadLogin(ctx context.Context, reader RelationChecker, subject, object string, active bool) (bool, error) {
	switch a.method {
	case iamv1.AccessBindingService_Get_FullMethodName,
		iamv1.AccessBindingService_ListAssignableRoles_FullMethodName,
		iamv1.AccessBindingService_ListByAccount_FullMethodName,
		iamv1.AccessBindingService_ListByScope_FullMethodName,
		iamv1.AccountService_Get_FullMethodName,
		iamv1.ClusterService_Get_FullMethodName,
		iamv1.ClusterService_ListAdmins_FullMethodName,
		iamv1.InternalClusterService_Get_FullMethodName,
		iamv1.InternalClusterService_ListAdmins_FullMethodName,
		iamv1.GroupService_Get_FullMethodName,
		iamv1.GroupService_ListMembers_FullMethodName,
		iamv1.SAKeyService_List_FullMethodName,
		iamv1.AccessKeyService_List_FullMethodName,
		iamv1.UserTokenService_List_FullMethodName,
		iamv1.PermissionCatalogService_ListPermissionCatalog_FullMethodName,
		iamv1.ServiceAccountService_Get_FullMethodName,
		iamv1.ProjectService_Get_FullMethodName,
		iamv1.UserService_Get_FullMethodName,
		iamv1.UserService_GetByMembership_FullMethodName,
		iamv1.MembershipService_Get_FullMethodName:
	default:
		return true, nil
	}

	sessions, _ := reader.(OperationSessions)
	login, valid, err := ResolveReadLogin(ctx, sessions)
	if err != nil || !valid || login.Subject != subject || !active {
		return false, err
	}
	if login.Account == "" {
		return true, nil
	}
	switch a.method {
	case iamv1.PermissionCatalogService_ListPermissionCatalog_FullMethodName:
		// Shared vocabulary. The normal cluster viewer check still applies.
		return true, nil
	case iamv1.AccessKeyService_List_FullMethodName,
		iamv1.UserTokenService_List_FullMethodName:
		// A person's inventory is global, including on self reads.
		return false, nil
	case iamv1.ClusterService_Get_FullMethodName,
		iamv1.ClusterService_ListAdmins_FullMethodName,
		iamv1.InternalClusterService_Get_FullMethodName,
		iamv1.InternalClusterService_ListAdmins_FullMethodName:
		return false, nil
	}
	if a.method == iamv1.UserService_Get_FullMethodName {
		// The user identity is global. The scoped read may address self.
		return object == "iam_user:"+strings.TrimPrefix(login.Subject, "user:"), nil
	}
	owner, ok := reader.(interface {
		ObjectAccount(string) domain.AccountID
	})
	if !ok {
		return false, iamerr.ErrUnavailable
	}
	return login.Allows(owner.ObjectAccount(object)), nil
}

// InventoryOnSnapshot repeats the public grant and administrator checks
// after the list has established its owner and login on the primary.
func InventoryOnSnapshot(ctx context.Context, reader RelationChecker, subject, relation, object string) (bool, error) {
	if reader == nil || subject == "" || object == "" || (relation != "token_reader" && relation != "v_list") {
		return false, nil
	}
	return (checkAdapter{inner: reader}).Check(ctx, subject, relation, object)
}
