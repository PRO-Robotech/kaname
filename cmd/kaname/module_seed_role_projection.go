// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
)

type moduleSeedRoleKey struct {
	id    domain.RoleID
	owner string
}

// withModuleSeedRoleProjection extends the existing role transaction for roles
// declared and granted by the same selected manifest. Each accepted role upsert
// closes its projection in that transaction so restart after commit is safe.
func withModuleSeedRoleProjection(tx moduleroles.TxRunner, bundle *granteffect.Bundle,
	own *manifest.Manifest, applied []*manifest.Manifest,
) moduleroles.TxRunner {
	targets := make(map[moduleSeedRoleKey]bool)
	add := func(m *manifest.Manifest, owner string) {
		if m == nil || m.Seed == nil || !m.RolesDeclared() {
			return
		}
		for _, binding := range m.Seed.AccessBindings {
			if binding.RoleID != "" {
				key := moduleSeedRoleKey{id: domain.SystemRoleID(domain.RoleName(binding.RoleID)), owner: owner}
				targets[key] = true
			}
		}
	}
	add(own, "")
	for _, m := range applied {
		add(m, m.Module)
	}
	if len(targets) == 0 {
		return tx
	}
	return moduleSeedRoleTxRunner{TxRunner: tx, bundle: bundle, targets: targets}
}

type moduleSeedRoleTxRunner struct {
	moduleroles.TxRunner
	bundle  *granteffect.Bundle
	targets map[moduleSeedRoleKey]bool
}

func (r moduleSeedRoleTxRunner) RunInWriteTx(ctx context.Context, fn func(context.Context, moduleroles.RoleWriter) error) error {
	return r.TxRunner.RunInWriteTx(ctx, func(ctx context.Context, w moduleroles.RoleWriter) error {
		return fn(ctx, &moduleSeedRoleWriter{
			RoleWriter: w, bundle: r.bundle, targets: r.targets, pending: make(map[domain.RoleID]domain.Role),
		})
	})
}

type moduleSeedRoleWriter struct {
	moduleroles.RoleWriter
	bundle  *granteffect.Bundle
	targets map[moduleSeedRoleKey]bool
	pending map[domain.RoleID]domain.Role
}

func (w *moduleSeedRoleWriter) UpsertSystemRole(ctx context.Context, role domain.Role) (domain.Role, bool, error) {
	stored, changed, err := w.RoleWriter.UpsertSystemRole(ctx, role)
	if err == nil && w.targets[moduleSeedRoleKey{id: role.ID, owner: role.OwnerModule}] {
		w.pending[role.ID] = role
	}
	return stored, changed, err
}

func (w *moduleSeedRoleWriter) ReplaceRuleRefs(ctx context.Context, id domain.RoleID, refs []domain.RoleRuleRef) error {
	if err := w.RoleWriter.ReplaceRuleRefs(ctx, id, refs); err != nil {
		return err
	}
	role, selected := w.pending[id]
	if !selected {
		return nil
	}
	// The module role applier writes refs only for a changed or revived row.
	projector, ok := w.RoleWriter.(interface {
		CompleteModuleSeedRoleProjection(context.Context, domain.Role, *granteffect.Bundle) error
	})
	if !ok {
		return fmt.Errorf("module seed role %s: role transaction has no projection writer", role.Name)
	}
	return projector.CompleteModuleSeedRoleProjection(ctx, role, w.bundle)
}
