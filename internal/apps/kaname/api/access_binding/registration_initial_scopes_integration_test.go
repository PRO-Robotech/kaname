// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package access_binding_test

import (
	"slices"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestAccountWriterInitialScopesRequireNewAssignmentAndPreserveLineage(t *testing.T) {
	w := newAWWorld(t)
	const replacementID = "aw-registry-scoped"

	assignment := func(id string) (scopes []domain.RegistrationInitialScope, removed bool) {
		t.Helper()
		require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT initial_registration_scopes,removed_at IS NOT NULL
 FROM ONLY kaname.registration_account_writer_assignment WHERE assignment_id=$1`, id).Scan(&scopes, &removed))
		return scopes, removed
	}
	oldID := w.plan.Assignments[0].AssignmentID
	old, removed := assignment(oldID)
	require.Empty(t, old)
	require.False(t, removed)

	plan := w.plan
	plan.Assignments = slices.Clone(w.plan.Assignments)
	plan.Assignments[0].InitialRegistrationScopes = []domain.RegistrationInitialScope{
		{ProjectID: string(w.prjA), ResourceTypes: []string{"registry.repositories", "registry.registries"}},
	}
	before := w.snapshot()
	require.ErrorContains(t, w.apply(plan), "use a new assignment ID")
	require.Equal(t, before, w.snapshot())

	plan.Assignments[0].AssignmentID = replacementID
	plan.Assignments[0].InitialRegistrationScopes[0].ProjectID = string(w.prjC)
	require.ErrorContains(t, w.apply(plan), "does not belong to account")
	require.Equal(t, before, w.snapshot())

	const missingProject = "prj00000000000000999"
	var exists bool
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.projects WHERE id=$1)`, missingProject).Scan(&exists))
	require.False(t, exists)
	plan.Assignments[0].InitialRegistrationScopes[0].ProjectID = missingProject
	require.ErrorContains(t, w.apply(plan), "does not belong to account")
	require.Equal(t, before, w.snapshot())

	plan.Assignments[0].InitialRegistrationScopes[0].ProjectID = string(w.prjA)
	require.NoError(t, w.apply(plan))
	old, removed = assignment(oldID)
	require.Empty(t, old)
	require.True(t, removed)
	scopes, removed := assignment(replacementID)
	require.Equal(t, []domain.RegistrationInitialScope{
		{ProjectID: string(w.prjA), ResourceTypes: []string{"registry.registries", "registry.repositories"}},
	}, scopes)
	require.False(t, removed)

	before = w.snapshot()
	require.NoError(t, w.apply(plan))
	require.ErrorContains(t, w.apply(w.plan), "stale plan")
	plan.Assignments[0].InitialRegistrationScopes = nil
	require.ErrorContains(t, w.apply(plan), "use a new assignment ID")
	require.Equal(t, before, w.snapshot())
	after, removed := assignment(replacementID)
	require.Equal(t, scopes, after)
	require.False(t, removed)
}
