// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"errors"
	"sort"

	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	rolerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
)

// CheckRoleGrantReferences follows method authorization on the same protected
// transaction. The caller supplies its admitted checker and principal.
func CheckRoleGrantReferences(ctx context.Context, roles rolerepo.WriterIface, checker kanamerepo.RelationChecker, subject string, owner domain.Role, caps []domain.GrantCapabilityRule) error {
	if len(caps) == 0 {
		return nil
	}
	refs, ok := roles.(rolerepo.GrantReferenceReader)
	if !ok {
		return iamerr.Wrapf(iamerr.ErrUnavailable, "Grant reference reader unavailable")
	}
	if err := refs.LockGrantAuthoringAxes(ctx, caps); err != nil {
		return err
	}
	account, err := refs.LockGrantOwnerAccount(ctx, owner)
	if err != nil {
		return err
	}
	ids := map[domain.RoleID]bool{}
	for _, cap := range caps {
		if cap.Kind == domain.GrantCapabilityBindRole {
			ids[cap.BoundRoleID] = true
		}
	}
	ordered := make([]domain.RoleID, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, id := range ordered {
		ref, err := refs.LockGrantReference(ctx, id)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, iamerr.ErrNotFound) {
				return iamerr.Wrapf(iamerr.ErrNotFound, "Role reference not found")
			}
			return iamerr.Wrapf(iamerr.ErrUnavailable, "Role reference reader unavailable")
		}
		// Один ID: канонический Get predicate не распараллеливает SQL одной TX.
		if !ref.Role.IsSystem {
			visible, e := authzfilter.VisibleSet(ctx, grantReferenceObjectChecker{checker}, subject, "iam_role", []string{string(id)})
			if e != nil {
				return e
			}
			if !visible[string(id)] {
				return iamerr.Wrapf(iamerr.ErrNotFound, "Role reference not found")
			}
		}
		if !ref.Live {
			return iamerr.Wrapf(iamerr.ErrNotFound, "Role reference not found")
		}
		if !rolerepo.CommonGrantAnchor(owner, account, ref.Role, ref.AccountID) {
			return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Role reference has no common grant scope")
		}
	}
	return nil
}

// kaname#1034: canonical Get использует ObjectChecker, а same-TX native порт
// предоставляет Check с уже сохранёнными Plans и person admission. Передаём
// вопрос тому же checker; непустые условия этот узкий порт не умеет доказать.
type grantReferenceObjectChecker struct{ checker kanamerepo.RelationChecker }

func (c grantReferenceObjectChecker) CheckWithContext(ctx context.Context, subject, relation, object string, conditions map[string]any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if c.checker == nil || len(conditions) != 0 {
		return false, iamerr.Wrapf(iamerr.ErrUnavailable, "Grant reference conditional checker unavailable")
	}
	return c.checker.Check(ctx, subject, relation, object)
}

var _ authzfilter.ObjectChecker = grantReferenceObjectChecker{}
