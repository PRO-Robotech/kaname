// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-CCR-07 и IAM-CCR-26 идут одним глаголом: отличается только
// потолок переселённых выдач. Событие появляется после фиксации отзыва.
func TestRoleConsequenceJournalFollowsConfirmedVerbCeiling(t *testing.T) {
	ctx, pool := catalogPool(t)
	widgets := probeResource("widgets", "get", "list", "update", "delete")
	gadgets := probeResource("gadgets", "get", "list", "update", "delete")
	spare := probeResource("spare", "get", "list")
	_, err := applierOver(t, pool).Apply(ctx, probeManifest(widgets, gadgets, spare))
	require.NoError(t, err)

	catRepo := kanamepg.NewCatalogRepo(pool)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)
	tenant := seedVerdictTenant(t, ctx, pool)
	ops := operations.NewRepo(pool, "kaname")
	create := roleapp.NewCreateRoleUseCase(kanamepg.New(pool, nil), ops, snapshot)
	op, err := create.Execute(declarerCtx(ctx, tenant.userID), domain.Role{
		AccountID: domain.AccountID(tenant.accountID),
		Name:      "consequence_verb_ceiling",
		Rules: domain.Rules{
			{Module: applierProbeModule, Resources: []string{widgets.Name}, Verbs: []string{"get"}},
			{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{"list"}},
		},
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	done := awaitOperation(t, ctx, ops, op.ID)
	require.Nil(t, done.Error)
	var meta iamv1.CreateRoleMetadata
	require.NoError(t, done.Metadata.UnmarshalTo(&meta))
	roleID := meta.GetRoleId()
	require.NotEmpty(t, roleID)

	roleProjections := func() (int, []string, []string) {
		t.Helper()
		var ruleRefs int
		var grants, selectors []string
		require.NoError(t, pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM kaname.role_rule_ref WHERE role_id = $1),
			ARRAY(SELECT object_type || ':' || verb FROM kaname.role_verb
			      WHERE role_id = $1 ORDER BY object_type, verb),
			ARRAY(SELECT to_jsonb(s)::text FROM kaname.role_rule_selectors s
			      WHERE role_id = $1 ORDER BY to_jsonb(s)::text)`, roleID).Scan(&ruleRefs, &grants, &selectors))
		return ruleRefs, grants, selectors
	}
	keptGrant := applierProbeModule + ".gadgets:list"
	beforeRefs, beforeGrants, beforeSelectors := roleProjections()
	require.Equal(t, 2, beforeRefs)
	require.Equal(t, []string{keptGrant, applierProbeModule + ".widgets:get"}, beforeGrants)
	require.Len(t, beforeSelectors, 2)
	require.Len(t, readCatalogConsequenceRoleEvents(t, ctx, pool, roleID, "CREATED"), 1)

	var journalHead int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT COALESCE(max(sequence_no), 0)
		FROM kaname.resource_journal`).Scan(&journalHead))
	roleEvents := func() []string {
		t.Helper()
		var events []string
		require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
			SELECT resource_id || ':' || event_type FROM kaname.resource_journal
			WHERE sequence_no > $1 AND resource_kind = 'iam_role' ORDER BY sequence_no
		)`, journalHead).Scan(&events))
		return events
	}

	narrowed := probeManifest(gadgets, spare)
	anchor, err := modulecatalog.AnchorOfDelivery([]*manifest.Manifest{narrowed})
	require.NoError(t, err)
	require.NotEmpty(t, anchor.AddedRows())
	req := verbRequest(t, ctx, pool, narrowed)
	req.Anchor = anchor
	req.MaxResettledRoleVerbs = modulecatalog.Limit(0)
	before := stateFingerprint(t, ctx, pool)
	applier := verbApplierOver(t, pool)
	caller := verbCallerCtx(ctx)

	rejected, err := applier.Apply(caller, req)
	require.ErrorIs(t, err, modulecatalog.ErrResettleCeilingExceeded)
	require.ErrorContains(t, err, "выдач глаголов переселено бы 1 при потолке 0 (max_resettled_role_verbs)")
	require.Equal(t, 1, rejected.RetiredResources)
	require.Equal(t, 5, rejected.RetiredVerbs)
	require.Equal(t, modulecatalog.Resettled{RuleRefs: 1, RoleVerbs: 1}, rejected.Resettled)
	require.Equal(t, 1, rejected.PrunedSelectorTypes)
	require.Equal(t, before, stateFingerprint(t, ctx, pool))
	afterRefs, afterGrants, afterSelectors := roleProjections()
	require.Equal(t, beforeRefs, afterRefs)
	require.Equal(t, beforeGrants, afterGrants)
	require.Equal(t, beforeSelectors, afterSelectors)
	require.Empty(t, roleEvents())

	req.MaxResettledRoleVerbs = modulecatalog.Limit(generousCeiling)
	committed, err := applier.Apply(caller, req)
	require.NoError(t, err)
	require.Equal(t, rejected, committed, "изменился только потолок, а переселение осталось тем же")
	require.NotEqual(t, before, stateFingerprint(t, ctx, pool))
	afterRefs, afterGrants, afterSelectors = roleProjections()
	require.Equal(t, 1, afterRefs)
	require.Equal(t, []string{keptGrant}, afterGrants)
	require.Len(t, afterSelectors, 1)
	require.Equal(t, []string{roleID + ":UPDATED"}, roleEvents())
}
