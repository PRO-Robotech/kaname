// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// IAM-CCR-21 проверяет неделимость применения и записи события. Снятие
// тестового отказа оставляет тот же манифест для проверок IAM-CCR-01 и IAM-CCR-05.
func TestRoleConsequenceJournalFailureRollsBackCatalogApply(t *testing.T) {
	ctx, pool := catalogPool(t)
	applier := applierOver(t, pool)
	catRepo := kanamepg.NewCatalogRepo(pool)
	repo := kanamepg.New(pool, nil)

	kept := probeResource("kept", "get")
	_, err := applier.Apply(ctx, probeManifest(verdictAppliedResource(), kept))
	require.NoError(t, err)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)

	tenant := seedVerdictTenant(t, ctx, pool)
	roleID, grants := declareRole(t, ctx, pool, repo, snapshot, tenant.accountID, tenant.userID,
		applierProbeModule, verdictAppliedRes)
	require.NotEmpty(t, grants)
	projections := func() [3]int {
		t.Helper()
		rules, verbs, selectors := tenantProjectionsNaming(t, ctx, pool, applierProbeModule, verdictAppliedRes)
		return [3]int{rules, verbs, selectors}
	}
	beforeProjections := projections()
	require.Positive(t, beforeProjections[0], "объявления правила")
	require.Positive(t, beforeProjections[1], "выдачи глаголов")
	require.Positive(t, beforeProjections[2], "селекторы правила")
	require.Empty(t, readCatalogConsequenceRoleEvents(t, ctx, pool, roleID, "UPDATED"))

	_, err = pool.Exec(ctx, `
		CREATE FUNCTION kaname.test_ccr21_reject_role_update() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		  RAISE EXCEPTION 'IAM-CCR-21 role journal write refused' USING ERRCODE = 'P0001';
		END;
		$$`)
	require.NoError(t, err)
	var createTrigger string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT format($ddl$
		  CREATE TRIGGER test_ccr21_reject_role_update
		  BEFORE INSERT ON kaname.resource_journal
		  FOR EACH ROW WHEN (NEW.resource_kind = 'iam_role' AND NEW.event_type = 'UPDATED' AND NEW.resource_id = %L)
		  EXECUTE FUNCTION kaname.test_ccr21_reject_role_update()
		$ddl$, $1::text)`, roleID).Scan(&createTrigger))
	_, err = pool.Exec(ctx, createTrigger)
	require.NoError(t, err)

	narrowed := probeManifest(kept)
	before := stateFingerprint(t, ctx, pool)
	_, err = applier.Apply(ctx, narrowed)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "P0001", pgErr.Code)
	require.Equal(t, "IAM-CCR-21 role journal write refused", pgErr.Message)
	require.Equal(t, before, stateFingerprint(t, ctx, pool))
	require.Equal(t, beforeProjections, projections())
	require.Empty(t, readCatalogConsequenceRoleEvents(t, ctx, pool, roleID, "UPDATED"))

	_, err = pool.Exec(ctx, `DROP TRIGGER test_ccr21_reject_role_update ON kaname.resource_journal`)
	require.NoError(t, err)
	report, err := applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.Positive(t, report.Resettled.RuleRefs)
	require.Positive(t, report.Resettled.RoleVerbs)
	require.Positive(t, report.PrunedSelectorTypes)
	require.Equal(t, [3]int{}, projections())
	var orphanSources []string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT array_agg(DISTINCT source) FROM kaname.role_grant_orphan
		WHERE role_id = $1 AND object_type = $2`, roleID, verdictAppliedDotted).Scan(&orphanSources))
	require.ElementsMatch(t, []string{"rule_ref", "role_verb"}, orphanSources)
	var pruned int
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT count(*) FROM kaname.role_selector_prune WHERE role_id = $1 AND object_type = $2`,
		roleID, verdictAppliedDotted).Scan(&pruned))
	require.Positive(t, pruned)
	updated := readCatalogConsequenceRoleEvents(t, ctx, pool, roleID, "UPDATED")
	require.Len(t, updated, 1)

	repeated, err := applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.False(t, repeated.Changed())
	require.Equal(t, updated, readCatalogConsequenceRoleEvents(t, ctx, pool, roleID, "UPDATED"))
}
