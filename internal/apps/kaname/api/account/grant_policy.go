// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

import (
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// GrantDeclarations описывает эффект операций аккаунта и действующие проверки.
// Проверка доступа к самому аккаунту не подтверждает право на всю выдачу,
// которая получилась бы после пересчёта селекторов.
func GrantDeclarations() []grantpolicy.CatalogDeclaration {
	return []grantpolicy.CatalogDeclaration{
		{FullMethod: iamv1.AccountService_GetSuspensionStatus_FullMethodName, Effect: grantpolicy.UnchangedAccess},
		{
			FullMethod: iamv1.AccountService_Suspend_FullMethodName,
			Effect:     grantpolicy.ChangesHolders, Direction: grantpolicy.WithdrawsAccess,
			WithdrawalAuthority: grantpolicy.TargetAccountSuspensionWithdrawal,
		},
		{
			// Restores only surviving grants. The writer confirms the operator
			// on the account again after acquiring the decision locks.
			FullMethod: iamv1.AccountService_Resume_FullMethodName,
			Effect:     grantpolicy.ChangesHolders, Direction: grantpolicy.ExpandsOrMixesAccess, RequiresCheck: true,
		},
		{
			// GetAccountUseCase.Execute (get.go) читает Reader.Accounts().Get;
			// AllowsVGet только проверяет видимость.
			FullMethod: iamv1.AccountService_Get_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// ListAccountsUseCase.Execute (list.go) читает кандидатов через Reader
			// и отбирает видимые строки без записи прав.
			FullMethod: iamv1.AccountService_List_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// Handler.ListOperations (handler.go) вызывает
			// shared.ScopedOperationPage с проверкой каждой страницы.
			FullMethod: iamv1.AccountService_ListOperations_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// ListAllOperationsUseCase.Execute (list_all_operations.go) проверяет
			// право аудита и читает opsRepo.List в пределах аккаунта.
			FullMethod: iamv1.AccountService_ListAllOperations_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// Подписанный писатель подтверждает точный bootstrap владельца
			// и Grant на прирост от действующих привязок и селекторов.
			FullMethod:    iamv1.AccountService_Create_FullMethodName,
			Effect:        grantpolicy.ChangesHoldersAndTier,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// Писатель проверяет Grant на прибавку по селекторам аккаунта
			// и вложенных правил, а также Apply для защищённых меток.
			FullMethod:    iamv1.AccountService_Update_FullMethodName,
			Effect:        grantpolicy.ChangesHoldersAndTier,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// Удаление отзывает привязки области через RevokeBindingsInScope.
			FullMethod:          iamv1.AccountService_Delete_FullMethodName,
			Effect:              grantpolicy.ChangesHoldersAndTier,
			Direction:           grantpolicy.WithdrawsAccess,
			WithdrawalAuthority: grantpolicy.TargetAccountDeletionWithdrawal,
		},
	}
}
