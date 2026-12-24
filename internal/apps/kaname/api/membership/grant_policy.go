// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package membership

import (
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// GrantDeclarations описывает исполняемые пути публичных операций членства.
func GrantDeclarations() []grantpolicy.CatalogDeclaration {
	return []grantpolicy.CatalogDeclaration{
		{
			// Подписанный писатель проверяет Grant на новое членство и выдачу
			// на проект. Продление проверяет право на аккаунт и источники доступа.
			FullMethod:    iamv1.MembershipService_Create_FullMethodName,
			Effect:        grantpolicy.ChangesHoldersAndTier,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// A pause affects only the named membership's access paths.
			FullMethod:          iamv1.MembershipService_Suspend_FullMethodName,
			Effect:              grantpolicy.ChangesHolders,
			Direction:           grantpolicy.WithdrawsAccess,
			WithdrawalAuthority: grantpolicy.TargetMembershipSuspensionWithdrawal,
		},
		{
			// Restoration requires the editor command and the returning effect.
			FullMethod:    iamv1.MembershipService_Resume_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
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
