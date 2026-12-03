// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package membership

import (
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// GrantDeclarations описывает все публичные операции членства по их
// исполняемым путям. Создание использует общий поток user.InviteUserUseCase;
// декларация не меняет его политику приглашения и выдачи роли.
func GrantDeclarations() []grantpolicy.CatalogDeclaration {
	return []grantpolicy.CatalogDeclaration{
		{
			// Общий с User.Invite подписанный сценарий проверяет Grant на новое
			// членство, в том числе без проекта, и на дополнительную выдачу.
			FullMethod:    iamv1.MembershipService_Create_FullMethodName,
			Effect:        grantpolicy.ChangesHoldersAndTier,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// GetMembershipUseCase.Execute (get.go) читает Reader.Get
			// с аккаунтом и идентификатором членства в условии отбора.
			FullMethod: iamv1.MembershipService_Get_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// ListMembershipsUseCase.Execute (list.go) читает Reader.List
			// в названном аккаунте; проверка формы и чтение не меняют доступ.
			FullMethod: iamv1.MembershipService_List_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// ListMyMembershipsUseCase.Execute (list_mine.go) читает
			// Reader.ListMine для личности из контекста без записи членства.
			FullMethod: iamv1.MembershipService_ListMine_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
	}
}
