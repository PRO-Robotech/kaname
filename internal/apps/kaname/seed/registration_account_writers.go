// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package seed

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
)

// RegistrationWriterPlan — конечный, проверенный вход установки. Отключённые
// записи — исключения только первого переключения; полномочий они никогда не создают.
type RegistrationWriterPlan struct {
	// Оператор подтверждает, что вход обслуживает только ревизия с проверкой аккаунта.
	RetireClusterWriter bool
	Assignments         []domain.RegistrationAccountWriter
	Disabled            []domain.DisabledRegistrationModule
}

type RegistrationWriterStore interface {
	ApplyRegistrationAccountWriters(context.Context, RegistrationWriterPlan) error
}

// ApplyRegistrationAccountWriters проверяет весь план по ТОМУ ЖЕ
// перечню модулей, что AuthN, до его атомарного применения в постоянном хранилище.
func ApplyRegistrationAccountWriters(ctx context.Context, store RegistrationWriterStore, roster moduleidentity.Roster, plan RegistrationWriterPlan) error {
	modules := map[string]bool{}
	writerModules := map[string]string{}
	for _, m := range roster.Identities() {
		modules[m.Service] = true
		if m.Profile == moduleidentity.ProfileModuleWriter {
			writerModules[m.Service] = m.CatalogModule
		}
	}
	ids, pairs := map[string]bool{}, map[string]bool{}
	var problems []string
	plan.Assignments = slices.Clone(plan.Assignments)
	for i, a := range plan.Assignments {
		if strings.TrimSpace(a.AssignmentID) == "" || strings.ContainsAny(a.AssignmentID, "* \t\n") || a.AccountID == "" || a.AccountID == "*" || !modules[a.Module] {
			problems = append(problems, fmt.Sprintf("invalid assignment %q (%s/%s)", a.AssignmentID, a.AccountID, a.Module))
		}
		if ids[a.AssignmentID] || pairs[a.AccountID+"/"+a.Module] {
			problems = append(problems, "duplicate assignment "+a.AssignmentID)
		}
		ids[a.AssignmentID], pairs[a.AccountID+"/"+a.Module] = true, true
		scopes, err := canonicalInitialRegistrationScopes(a.InitialRegistrationScopes, writerModules[a.Module])
		if err != nil {
			problems = append(problems, fmt.Sprintf("assignment %q initial_registration_scopes: %v", a.AssignmentID, err))
		}
		plan.Assignments[i].InitialRegistrationScopes = scopes
	}
	disabled := map[string]bool{}
	for _, d := range plan.Disabled {
		key := d.AccountID + "/" + d.Module
		if d.AccountID == "" || d.AccountID == "*" || !modules[d.Module] || strings.TrimSpace(d.Reason) == "" || disabled[key] || pairs[key] {
			problems = append(problems, "invalid disabled-module exception "+key)
		}
		disabled[key] = true
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("registration-account-writers preflight: %s", strings.Join(problems, "; "))
	}
	if store == nil {
		return fmt.Errorf("registration-account-writers store is required")
	}
	return store.ApplyRegistrationAccountWriters(ctx, plan)
}

func canonicalInitialRegistrationScopes(scopes []domain.RegistrationInitialScope, catalogModule string) ([]domain.RegistrationInitialScope, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	if catalogModule == "" {
		return nil, fmt.Errorf("module-writer identity is required")
	}
	if len(scopes) > domain.MaxInitialRegistrationProjects {
		return nil, fmt.Errorf("at most %d projects are allowed", domain.MaxInitialRegistrationProjects)
	}
	canonical := slices.Clone(scopes)
	slices.SortFunc(canonical, func(a, b domain.RegistrationInitialScope) int {
		return strings.Compare(a.ProjectID, b.ProjectID)
	})
	for i, scope := range canonical {
		if !ids.IsValid(scope.ProjectID, domain.PrefixProject) || (i > 0 && scope.ProjectID == canonical[i-1].ProjectID) {
			return nil, fmt.Errorf("invalid or repeated project %q", scope.ProjectID)
		}
		if len(scope.ResourceTypes) == 0 || len(scope.ResourceTypes) > domain.MaxInitialRegistrationTypesPerProject {
			return nil, fmt.Errorf("project %q requires between 1 and %d resource types", scope.ProjectID, domain.MaxInitialRegistrationTypesPerProject)
		}
		types := slices.Clone(scope.ResourceTypes)
		slices.Sort(types)
		for j, dotted := range types {
			if !domain.IsInitialRegistrationType(dotted, catalogModule) || (j > 0 && dotted == types[j-1]) {
				return nil, fmt.Errorf("project %q has invalid or repeated %s resource type %q", scope.ProjectID, catalogModule, dotted)
			}
		}
		canonical[i].ResourceTypes = types
	}
	return canonical, nil
}
