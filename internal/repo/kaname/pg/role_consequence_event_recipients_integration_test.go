// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-CCR-02 и IAM-CCR-03. В одном мире снимаются сначала тип без
// ссылок, затем тип, который называют две разные роли.
func TestCatalogConsequenceNotifiesEveryAffectedRoleAndOnlyAffectedRoles(t *testing.T) {
	ctx, pool := catalogPool(t)
	applier := applierOver(t, pool)
	withdrawn := verdictAppliedResource()
	spare := probeResource("spare", "get")
	kept := probeResource("kept", "get")
	full := probeManifest(withdrawn, spare, kept)
	_, err := applier.Apply(ctx, full)
	require.NoError(t, err)

	catRepo := kanamepg.NewCatalogRepo(pool)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)
	tenant := seedVerdictTenant(t, ctx, pool)
	ops := operations.NewRepo(pool, "kaname")
	create := roleapp.NewCreateRoleUseCase(kanamepg.New(pool, nil), ops, snapshot)
	declare := func(name, module, resource string) string {
		t.Helper()
		op, err := create.Execute(declarerCtx(ctx, tenant.userID), domain.Role{
			AccountID: domain.AccountID(tenant.accountID),
			Name:      domain.RoleName(name),
			Rules:     probeRules(module, resource),
		})
		require.NoError(t, err)
		done := awaitOperation(t, ctx, ops, op.ID)
		require.Nil(t, done.Error)
		var meta iamv1.CreateRoleMetadata
		require.NoError(t, done.Metadata.UnmarshalTo(&meta))
		require.NotEmpty(t, meta.GetRoleId())
		return meta.GetRoleId()
	}
	first := declare("ccr_first_affected", applierProbeModule, verdictAppliedRes)
	second := declare("ccr_second_affected", applierProbeModule, verdictAppliedRes)
	unaffected := declare("ccr_unaffected", "vpc", "network")
	for _, id := range []string{first, second, unaffected} {
		require.Len(t, readCatalogConsequenceRoleEvents(t, ctx, pool, id, "CREATED"), 1)
	}
	var since int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT coalesce(max(sequence_no), 0)
		FROM kaname.resource_journal`).Scan(&since))
	roleEvents := func() []string {
		t.Helper()
		var events []string
		require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
			SELECT resource_id || ':' || event_type FROM kaname.resource_journal
			WHERE sequence_no > $1 AND resource_kind = 'iam_role' ORDER BY sequence_no
		)`, since).Scan(&events))
		return events
	}
	withoutSpare, err := applier.Apply(ctx, probeManifest(withdrawn, kept))
	require.NoError(t, err)
	require.Equal(t, 1, withoutSpare.RetiredResources)
	require.Zero(t, withoutSpare.Resettled)
	require.Zero(t, withoutSpare.PrunedSelectorTypes)
	require.Empty(t, roleEvents(), "снятие неиспользуемого типа не даёт событий роли")
	_, err = applier.Apply(ctx, full)
	require.NoError(t, err)
	require.Empty(t, roleEvents(), "восстановление неиспользуемого типа не даёт событий роли")

	narrowed := probeManifest(spare, kept)
	withoutReferenced, err := applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.Equal(t, 1, withoutReferenced.RetiredResources)
	require.Equal(t, 2, withoutReferenced.Resettled.RuleRefs)
	require.Positive(t, withoutReferenced.Resettled.RoleVerbs)
	require.Equal(t, 2, withoutReferenced.PrunedSelectorTypes)
	want := []string{first + ":UPDATED", second + ":UPDATED"}
	require.ElementsMatch(t, want, roleEvents(), "каждая затронутая роль получает ровно одно событие")

	repeat, err := applier.Apply(ctx, narrowed)
	require.NoError(t, err)
	require.False(t, repeat.Changed())
	require.ElementsMatch(t, want, roleEvents(), "IAM-CCR-05: повтор не даёт событий ни одной роли")
}
