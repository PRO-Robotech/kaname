// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user_tokens

import (
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// GrantDeclarations описывает эффекты личных удостоверений по исполняемым путям.
func GrantDeclarations() []grantpolicy.CatalogDeclaration {
	return []grantpolicy.CatalogDeclaration{
		{
			// Startup требует подписанный IssueWriter. При записи он сверяет
			// актуальное владение своим субъектом или явную выдачу удостоверения
			// для другого субъекта. Проверка действует и после ожидания записи.
			FullMethod:    iamv1.UserTokenService_Issue_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// ListUserTokensUseCase.Execute вызывает только repo.List;
			// преобразование записей в ответ нового удостоверения не выдаёт.
			FullMethod: iamv1.UserTokenService_List_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// RevokeUserTokenUseCase.doRevoke удаляет принадлежащее человеку
			// удостоверение через DeleteOwnedByID. Этот носитель перестаёт
			// допускать предъявителя, но назначения и ярусы не меняются.
			FullMethod:          iamv1.UserTokenService_Revoke_FullMethodName,
			Effect:              grantpolicy.ChangesHolders,
			Direction:           grantpolicy.WithdrawsAccess,
			WithdrawalAuthority: grantpolicy.TargetUserCredentialWithdrawal,
		},
	}
}
