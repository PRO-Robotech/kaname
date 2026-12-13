// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-CCR-06 и IAM-CCR-08 проверяют оболочку событий обеих областей и
// возможность править правила роли аккаунта по версии, снятой до отзыва.
func TestCatalogWithdrawalKeepsRoleJournalScopeAndEditorVersion(t *testing.T) {
	ctx, pool := catalogPool(t)
	applier := applierOver(t, pool)
	catRepo := kanamepg.NewCatalogRepo(pool)
	repo := kanamepg.New(pool, nil)

	withdrawn := verdictAppliedResource()
	withdrawn.Verbs = probeResource(verdictAppliedRes, "get").Verbs
	kept := probeResource("kept", "list")
	_, err := applier.Apply(ctx, probeManifest(withdrawn, kept))
	require.NoError(t, err)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)

	tenant := seedVerdictTenant(t, ctx, pool)
	accountRoleID, grants := declareRole(t, ctx, pool, repo, snapshot, tenant.accountID, tenant.userID,
		applierProbeModule, verdictAppliedRes)
	require.Equal(t, []string{"get"}, verbsOf(grants))

	actor := declarerCtx(ctx, tenant.userID)
	ops := operations.NewRepo(pool, "kaname")
	create := roleapp.NewCreateRoleUseCase(repo, ops, snapshot)
	op, err := create.Execute(actor, domain.Role{
		ProjectID: domain.ProjectID(tenant.projectID),
		Name:      "withdrawn_project_role",
		Rules:     probeRules(applierProbeModule, verdictAppliedRes),
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	createdProject := awaitOperation(t, ctx, ops, op.ID)
	require.Nil(t, createdProject.Error)
	var meta iamv1.CreateRoleMetadata
	require.NoError(t, createdProject.Metadata.UnmarshalTo(&meta))
	projectRoleID := meta.GetRoleId()
	require.NotEmpty(t, projectRoleID)

	readAccountRole := func() (domain.Role, string) {
		t.Helper()
		reader, err := repo.Reader(ctx)
		require.NoError(t, err)
		defer func() { _ = reader.Rollback(ctx) }()
		r, version, err := reader.Roles().GetWithVersion(ctx, domain.RoleID(accountRoleID))
		require.NoError(t, err)
		return r, version
	}
	before, version := readAccountRole()
	require.NotEmpty(t, version)

	report, err := applier.Apply(ctx, probeManifest(kept))
	require.NoError(t, err)
	require.Equal(t, 2, report.Resettled.RuleRefs)
	require.Equal(t, 2, report.Resettled.RoleVerbs)
	require.Equal(t, 2, report.PrunedSelectorTypes)

	for _, fixture := range []struct{ id, project, scopeType, scopeID string }{
		{accountRoleID, "", "account", tenant.accountID},
		{projectRoleID, tenant.projectID, "project", tenant.projectID},
	} {
		var orphanCount int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.role_grant_orphan
			WHERE role_id = $1 AND object_type = $2`, fixture.id, verdictAppliedDotted).Scan(&orphanCount))
		require.Equal(t, 2, orphanCount, "отзыв затронул именно эту роль")
		created := readCatalogConsequenceRoleEvents(t, ctx, pool, fixture.id, "CREATED")
		updated := readCatalogConsequenceRoleEvents(t, ctx, pool, fixture.id, "UPDATED")
		require.Len(t, created, 1)
		require.Equal(t, created, updated)
		require.Equal(t, fixture.project, updated[0].Project)
		require.JSONEq(t, `[{"type":"`+fixture.scopeType+`","id":"`+fixture.scopeID+`"}]`, updated[0].Scope)
		require.JSONEq(t, `{"id":"`+fixture.id+`"}`, updated[0].Payload)
	}

	after, afterVersion := readAccountRole()
	require.Equal(t, before.UpdatedAt, after.UpdatedAt)
	require.Equal(t, version, afterVersion)
	require.NoError(t, snapshot.Refresh(ctx))
	update := roleapp.NewUpdateRoleUseCase(repo, ops, snapshot).
		WithGrantAuthority(accessbindingapp.NewScopeGrantAuthority(repo, nil))
	newRules := domain.Rules{{Module: applierProbeModule, Resources: []string{"kept"}, Verbs: []string{"list"}}}
	op, err = update.Execute(actor, roleapp.UpdateRoleInput{
		ID: domain.RoleID(accountRoleID), Rules: newRules, UpdateMask: []string{"rules"}, ResourceVersion: version,
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	require.Nil(t, awaitOperation(t, ctx, ops, op.ID).Error)
	edited, editedVersion := readAccountRole()
	require.Equal(t, newRules, edited.Rules)
	require.NotEqual(t, version, editedVersion)
}
