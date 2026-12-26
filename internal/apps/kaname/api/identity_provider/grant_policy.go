// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package identity_provider

import (
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// GrantDeclarations описывает влияние операций IdentityProviderService на
// держателей доступа (kaname#1185). Регистрация и изменение доверия внешнему
// издателю меняет круг предъявителей, но не переписывает роли и ярусы прав;
// каждая мутация проверяет владельца аккаунта (или super_admin для WORKLOAD),
// v_update и свежесть ACR внутри обработчика и повторно перед COMMIT.
func GrantDeclarations() []grantpolicy.CatalogDeclaration {
	return []grantpolicy.CatalogDeclaration{
		{
			// Чтение с проверкой v_get на аккаунте и фильтрацией active_bindings.
			FullMethod: iamv1.IdentityProviderService_Get_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// Постраничное чтение с проверкой v_get на аккаунте и курсором видимости.
			FullMethod: iamv1.IdentityProviderService_List_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// Диагностическая проверка TLS/метаданных/ключей без изменения доверия.
			FullMethod: iamv1.IdentityProviderService_Test_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// Создаёт запись доверия IdentityProvider (WORKLOAD или HUMAN_LOGIN)
			// после проверки полномочий и свежести ACR в обработчике и транзакции.
			FullMethod:    iamv1.IdentityProviderService_Create_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// Утверждает новую версию политики доверия WORKLOAD с перепроверкой
			// полномочий и ETag в транзакции.
			FullMethod:    iamv1.IdentityProviderService_PreparePolicy_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// Экстренно запрещает ключ подписи WORKLOAD и публикует инвалидацию.
			FullMethod:    iamv1.IdentityProviderService_RevokeKey_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.WithdrawsAccess,
			RequiresCheck: true,
		},
		{
			// Обновляет конфигурацию HUMAN_LOGIN (требует владельца и свежий WebAuthn).
			FullMethod:    iamv1.IdentityProviderService_UpdateConfig_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// Включает проверенную версию IdentityProvider после проверки полномочий.
			FullMethod:    iamv1.IdentityProviderService_Enable_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.ExpandsOrMixesAccess,
			RequiresCheck: true,
		},
		{
			// Останавливает новые входы/обмены через указанного издателя.
			FullMethod:    iamv1.IdentityProviderService_Disable_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.WithdrawsAccess,
			RequiresCheck: true,
		},
		{
			// Выводит издателя из эксплуатации и закрывает его активное доверие.
			FullMethod:    iamv1.IdentityProviderService_Retire_FullMethodName,
			Effect:        grantpolicy.ChangesHolders,
			Direction:     grantpolicy.WithdrawsAccess,
			RequiresCheck: true,
		},
	}
}
