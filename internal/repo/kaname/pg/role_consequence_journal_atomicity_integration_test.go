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

// IAM-CCR-11 связывает событие с отозванной выдачей: та же пара снова
// отзывается после оживления ресурса, хотя запись прежнего отзыва уже есть.
func TestRoleConsequenceJournalRecordsAnotherWithdrawalWithExistingOrphans(t *testing.T) {
	ctx, pool := catalogPool(t)
	applier := applierOver(t, pool)
	catRepo := kanamepg.NewCatalogRepo(pool)
	repo := kanamepg.New(pool, nil)

	withdrawn := verdictAppliedResource()
	withdrawn.Verbs = probeResource(verdictAppliedRes, "get").Verbs
	kept := probeResource("kept", "get")
	full := probeManifest(withdrawn, kept)
	narrowed := probeManifest(kept)
	_, err := applier.Apply(ctx, full)
	require.NoError(t, err)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)

	tenant := seedVerdictTenant(t, ctx, pool)
	roleID, grants := declareRole(t, ctx, pool, repo, snapshot, tenant.accountID, tenant.userID,
		applierProbeModule, verdictAppliedRes)
	require.Equal(t, []string{"get"}, verbsOf(grants))
	projections := func() [3]int {
		t.Helper()
		rules, verbs, selectors := tenantProjectionsNaming(t, ctx, pool, applierProbeModule, verdictAppliedRes)
		return [3]int{rules, verbs, selectors}
	}
	orphanRows := func() []string {
		t.Helper()
		var rows []string
		require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
			SELECT to_jsonb(o)::text FROM kaname.role_grant_orphan o
			WHERE o.role_id = $1 AND o.object_type = $2 ORDER BY o.source, o.verb
		)`, roleID, verdictAppliedDotted).Scan(&rows))
		return rows
	}
	updates := func() []catalogConsequenceRoleEvent {
		t.Helper()
		return readCatalogConsequenceRoleEvents(t, ctx, pool, roleID, "UPDATED")
	}
	require.Equal(t, [3]int{1, 1, 1}, projections())
	require.Empty(t, orphanRows())
	require.Empty(t, updates())

	_, err = applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.Equal(t, [3]int{}, projections())
	firstOrphans := orphanRows()
	require.Len(t, firstOrphans, 2)
	require.Len(t, updates(), 1)
	require.NoError(t, snapshot.Refresh(ctx))
	require.Empty(t, snapshotProjectionOf(snapshot.Facts(), applierProbeModule, verdictAppliedRes))

	var journalHead int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT coalesce(max(sequence_no), 0)
		FROM kaname.resource_journal`).Scan(&journalHead))
	revived, err := applier.Apply(ctx, full)
	require.NoError(t, err)
	require.Equal(t, 1, revived.WrittenResources)
	require.Equal(t, [3]int{}, projections())
	require.NoError(t, snapshot.Refresh(ctx))
	var roleEvents int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.resource_journal
		WHERE sequence_no > $1 AND resource_kind = 'iam_role'`, journalHead).Scan(&roleEvents))
	require.Zero(t, roleEvents, "IAM-CCR-23: оживление без перевыдачи не даёт событий ролей")
	grants = redeclareRole(t, ctx, pool, repo, snapshot, roleID, tenant.userID, applierProbeModule, verdictAppliedRes)
	require.Equal(t, []string{"get"}, verbsOf(grants))
	require.Equal(t, [3]int{1, 1, 1}, projections())
	require.Equal(t, firstOrphans, orphanRows())
	before := updates()

	report, err := applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.Equal(t, 1, report.Resettled.RuleRefs)
	require.Equal(t, 1, report.Resettled.RoleVerbs)
	require.Equal(t, 1, report.PrunedSelectorTypes)
	require.Equal(t, [3]int{}, projections())
	require.Equal(t, firstOrphans, orphanRows(), "записи первого отзыва сохраняются без изменений")
	after := updates()
	require.Len(t, after, len(before)+1, "повторный отзыв выданного права даёт новое событие")
	require.Equal(t, before, after[:len(before)])

	repeated, err := applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.False(t, repeated.Changed())
	require.Equal(t, after, updates())
}
