// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/jackc/pgx/v5"
)

type moduleSeedDeclaredRole struct {
	ID          string          `json:"id"`
	Rules       json.RawMessage `json:"rules"`
	Permissions []string        `json:"permissions"`
}

// moduleSeedRoleDeclarations selects the roles referenced by the seed from the
// canonical cluster role compiler. SQL derives their projection from the held
// authority bundle. A document without a roles section uses existing roles.
func moduleSeedRoleDeclarations(ctx context.Context, tx pgx.Tx, m *manifest.Manifest, selection ModuleSeedSelection) ([]byte, error) {
	if !m.RolesDeclared() {
		return nil, nil
	}
	wanted := make(map[string]bool)
	for _, binding := range m.Seed.AccessBindings {
		if binding.RoleID != "" {
			wanted[binding.RoleID] = true
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}

	rows, err := authorityCatalogSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	registry, err := seed.LoadPermissionRegistry(ctx, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, err
	}
	rights, _, _, err := moduleroles.BuildCatalogRightsExport(rows.Live, registry)
	if err != nil {
		return nil, err
	}

	owner := m.Module
	if selection == ModuleSeedImageOwn {
		owner = ""
	}
	roles, _, err := moduleroles.CompileClusterRoles(m, owner, rights)
	if err != nil {
		return nil, err
	}
	declared := make(map[string]moduleSeedDeclaredRole, len(wanted))
	for _, r := range roles {
		name := string(r.Name)
		if !wanted[name] {
			continue
		}
		rules, err := rulesToJSON(r.Rules)
		if err != nil {
			return nil, err
		}
		declared[name] = moduleSeedDeclaredRole{ID: string(r.ID), Rules: rules, Permissions: stringSlice(r.Permissions)}
	}
	if len(declared) != len(wanted) {
		return nil, fmt.Errorf("module %s: seed role has no cluster-tier declaration", m.Module)
	}
	return json.Marshal(declared)
}
