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
		iamv1.AccountService_Get_FullMethodName,
		iamv1.GroupService_Get_FullMethodName,
		iamv1.GroupService_ListMembers_FullMethodName,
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
