// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package role

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// roleGrantPolicy связывает декларации с исполняемыми проверками. Проверка
// метода отделена от проверки предлагаемого содержимого роли: право править
// метаданные само по себе не доказывает право менять доступ через метки.
var roleGrantPolicy = struct {
	create      grantpolicy.CatalogDeclaration
	update      grantpolicy.CatalogDeclaration
	content     func(context.Context, kaname.SemanticAuthorityWriter, domain.Subject, domain.Role, bool) error
	method      func(context.Context, kaname.SemanticAuthorityWriter, domain.Subject, domain.Role, bool) error
	legacyRules func(*UpdateRoleUseCase, context.Context, domain.RoleID) error
}{
	create: grantpolicy.CatalogDeclaration{
		// Подписанный писатель проверяет содержимое роли и Grant на
		// прибавку доступа к создаваемой роли по действующим селекторам.
		FullMethod:    iamv1.RoleService_Create_FullMethodName,
		Effect:        grantpolicy.ChangesHoldersAndTier,
		Direction:     grantpolicy.ExpandsOrMixesAccess,
		RequiresCheck: true,
	},
	update: grantpolicy.CatalogDeclaration{
		// Grant проверяет эффекты изменений правил, labels и accessLabels
		// по удержанным источникам. У переноса селектора своя проверка Grant.
		FullMethod:    iamv1.RoleService_Update_FullMethodName,
		Effect:        grantpolicy.ChangesHoldersAndTier,
		Direction:     grantpolicy.ExpandsOrMixesAccess,
		RequiresCheck: true,
	},
	content:     grantpolicy.RequireRole,
	method:      grantpolicy.RequireRoleMethod,
	legacyRules: (*UpdateRoleUseCase).requireRulesGrantAuthority,
}

// GrantDeclarations описывает публичные RPC. Композиция требует подписанный
// писатель для Create и Update до принятия операции.
func GrantDeclarations() []grantpolicy.CatalogDeclaration {
	return []grantpolicy.CatalogDeclaration{
		{
			// GetRoleUseCase.Execute (get.go) читает роль; attachIntegrity
			// (integrity.go) читает проекции и заполняет только ответ.
			FullMethod: iamv1.RoleService_Get_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// ListRolesUseCase.Execute (list.go) читает и фильтрует роли;
			// attachIntegrity (integrity.go) заполняет ответ по читающим портам.
			FullMethod: iamv1.RoleService_List_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		{
			// Handler.ListOperations (handler.go) вызывает
			// shared.ListOperationsUseCase.Execute (operations.ListForCaller).
			FullMethod: iamv1.RoleService_ListOperations_FullMethodName,
			Effect:     grantpolicy.UnchangedAccess,
		},
		roleGrantPolicy.create,
		roleGrantPolicy.update,
		{
			// ESC §2 п.4: удаление роли сужает доступ по праву v_delete на ней.
			FullMethod:          iamv1.RoleService_Delete_FullMethodName,
			Effect:              grantpolicy.ChangesHoldersAndTier,
			Direction:           grantpolicy.WithdrawsAccess,
			WithdrawalAuthority: grantpolicy.TargetRoleDeletionWithdrawal,
		},
	}
}
