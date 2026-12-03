// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package reconcile

import (
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// ProducesObjectTuple проверяет ровно тот вывод, которым полный и точечный
// reconcile выпускают кортеж. Ledger и наличие relation_fact не являются
// аргументами этой функции. Вызывающий подтверждает живость binding/role/catalog.
func ProducesObjectTuple(cat *catalog.Facts, bs BindingScope, object domain.MirrorObject, ancestors []domain.MirrorObject, tuple domain.MembershipTuple) (bool, error) {
	return producesObjectTuple(cat, bs, object, ancestors, tuple, nil)
}

// ProducesTargetMemberTuple additionally requires the exact ACTIVE member
// row, including its rule fingerprint, to be produced by the same derivation.
func ProducesTargetMemberTuple(cat *catalog.Facts, bs BindingScope, object domain.MirrorObject, ancestors []domain.MirrorObject, member domain.TargetMember, tuple domain.MembershipTuple) (bool, error) {
	if member.BindingID != bs.BindingID || string(member.RoleID) != bs.RoleID || member.ObjectType != object.ObjectType ||
		member.ObjectID != object.ObjectID || member.VerificationStatus != domain.VerificationActive || member.RuleFP == "" {
		return false, nil
	}
	return producesObjectTuple(cat, bs, object, ancestors, tuple, &member)
}

func producesObjectTuple(cat *catalog.Facts, bs BindingScope, object domain.MirrorObject, ancestors []domain.MirrorObject, tuple domain.MembershipTuple, expected *domain.TargetMember) (bool, error) {
	desired, err := desiredMembersForObject(cat, bs, object, ancestors)
	if err != nil {
		return false, err
	}
	if !object.IsContainedIn(bs.Scope) {
		return false, nil
	}
	for _, member := range desired {
		if expected != nil && (member.RuleFP != expected.RuleFP || member.ObjectType != expected.ObjectType || member.ObjectID != expected.ObjectID || member.Status != expected.VerificationStatus) {
			continue
		}
		for _, candidate := range member.Tuples {
			if candidate == tuple {
				return true, nil
			}
		}
	}
	return false, nil
}
