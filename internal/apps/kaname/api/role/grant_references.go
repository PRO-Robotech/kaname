// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package role

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// Plans приходит из admitted composition корня; глобальный Shared не читается.
func (u *CreateRoleUseCase) WithGrantReferencePlans(p *authzmodel.Plans) *CreateRoleUseCase {
	u.referencePlans = p
	return u
}
func (u *UpdateRoleUseCase) WithGrantReferencePlans(p *authzmodel.Plans) *UpdateRoleUseCase {
	u.referencePlans = p
	return u
}

func checkGrantReferences(ctx context.Context, w Writer, owner domain.Role, caps []domain.GrantCapabilityRule, create bool, plans *authzmodel.Plans) error {
	if len(caps) == 0 {
		return nil
	}
	var checker kanamerepo.RelationChecker
	var err error
	subject := principalSubject(operations.PrincipalFromContext(ctx))
	if semantic, ok := w.(kanamerepo.SemanticAuthorityWriter); ok {
		// Обычная authority подтверждается независимо от proposed content.
		// Проверка ссылок продолжает использовать настоящий pinned native checker.
		if err = grantpolicy.RequireRoleMethod(ctx, semantic, grantpolicy.Actor(ctx), owner, create); err != nil {
			return err
		}
		checker = semantic.SemanticRelationChecker()
		if checker == nil {
			return iamerr.Wrapf(iamerr.ErrUnavailable, "Grant reference model unavailable")
		}
	} else {
		if plans == nil {
			return iamerr.Wrapf(iamerr.ErrUnavailable, "Grant reference model unavailable")
		}
		checker, err = w.TransactionRelationChecker(plans)
		if err != nil {
			return err
		}
		relation, object := "v_update", "iam_role:"+string(owner.ID)
		if create {
			relation = "editor"
			object = "account:" + string(owner.AccountID)
			if owner.ProjectID != "" {
				object = "project:" + string(owner.ProjectID)
			}
		}
		if subject == "" {
			return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Role authoring denied")
		}
		allowed, e := checker.Check(ctx, subject, relation, object)
		if e != nil {
			return e
		}
		if !allowed {
			return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Role authoring denied")
		}
	}
	return grantpolicy.CheckRoleGrantReferences(ctx, w.RolesW(), checker, subject, owner, caps)
}
