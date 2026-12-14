// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-CCR-04. Снятие действия живого ресурса меняет ведомость роли F
// без снятия выданного права. Роль E продолжает давать list без события.
func TestCatalogActionWithdrawalNotifiesRoleWithOnlyRuleReferenceChange(t *testing.T) {
	ctx, pool := catalogPool(t)
	applier := applierOver(t, pool)
	widgets := probeResource("widgets", "get", "list", "update", "delete")
	gadgets := probeResource("gadgets", "get", "list", "update", "delete")
	spare := probeResource("spare", "get", "list")
	_, err := applier.Apply(ctx, probeManifest(widgets, gadgets, spare))
	require.NoError(t, err)

	catRepo := kanamepg.NewCatalogRepo(pool)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	snapshot, err := catalog.NewSnapshot(halves, catRepo, nil, nil)
	require.NoError(t, err)
	tenant := seedVerdictTenant(t, ctx, pool)
	markAddressVerified(t, ctx, pool, tenant.userID)
	repo := kanamepg.New(pool, nil)
	writer, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	require.NoError(t, writer.EmitFGARelationWrite(ctx, []service.RelationTuple{
		{User: "user:" + tenant.userID, Relation: "owner", Object: "account:" + tenant.accountID},
	}))
	require.NoError(t, writer.Commit(ctx))

	actor := declarerCtx(ctx, tenant.userID)
	ops := operations.NewRepo(pool, "kaname")
	create := roleapp.NewCreateRoleUseCase(repo, ops, snapshot)
	declare := func(name, verb string) string {
		t.Helper()
		op, err := create.Execute(actor, domain.Role{
			AccountID: domain.AccountID(tenant.accountID),
			Name:      domain.RoleName(name),
			Rules:     domain.Rules{{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{verb}}},
		})
		require.NoError(t, err)
		require.NotNil(t, op)
		done := awaitOperation(t, ctx, ops, op.ID)
		require.Nil(t, done.Error)
		var meta iamv1.CreateRoleMetadata
		require.NoError(t, done.Metadata.UnmarshalTo(&meta))
		require.NotEmpty(t, meta.GetRoleId())
		return meta.GetRoleId()
	}
	neighbor := declare("ccr_list_gadgets", "list")
	affected := declare("ccr_update_gadgets", "update")
	verdict := authzcascade.WrapAdmitted(relverdict.NewAsker(pool), personmarks.New(pool))
	reader := roleapp.NewGetRoleUseCase(repo, snapshot).WithRelationStore(verdict)
	handler := roleapp.NewHandler(nil, nil, nil, reader, nil)
	readRole := func(id string) *iamv1.Role {
		t.Helper()
		got, err := handler.Get(actor, &iamv1.GetRoleRequest{RoleId: id})
		require.NoError(t, err)
		return got
	}
	roleVerbs := func(id string) []string {
		t.Helper()
		var verbs []string
		require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
			SELECT verb FROM kaname.role_verb WHERE role_id = $1 AND object_type = $2 ORDER BY verb
		)`, id, applierProbeModule+".gadgets").Scan(&verbs))
		return verbs
	}
	require.Equal(t, []string{"list"}, roleVerbs(neighbor))
	require.Equal(t, []string{"delete", "update"}, roleVerbs(affected))
	for _, id := range []string{neighbor, affected} {
		require.Empty(t, readRole(id).GetWithdrawnGrants())
		require.Len(t, readCatalogConsequenceRoleEvents(t, ctx, pool, id, "CREATED"), 1)
	}
	var journalHead int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT coalesce(max(sequence_no), 0)
		FROM kaname.resource_journal`).Scan(&journalHead))

	report, err := applier.Apply(ctx, probeManifest(widgets, probeResource("gadgets", "get", "list", "delete"), spare))
	require.NoError(t, err)
	require.Zero(t, report.RetiredResources)
	require.Equal(t, 1, report.RetiredVerbs)
	require.Equal(t, 1, report.Resettled.RuleRefs)
	require.Zero(t, report.Resettled.RoleVerbs)
	require.Zero(t, report.PrunedSelectorTypes)
	require.Equal(t, []string{"list"}, roleVerbs(neighbor))
	require.Equal(t, []string{"delete", "update"}, roleVerbs(affected))

	var events []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
		SELECT resource_id || ':' || event_type FROM kaname.resource_journal
		WHERE sequence_no > $1 AND resource_kind = 'iam_role' ORDER BY sequence_no
	)`, journalHead).Scan(&events))
	require.Equal(t, []string{affected + ":UPDATED"}, events)

	require.NoError(t, snapshot.Refresh(ctx))
	withdrawn := readRole(affected).GetWithdrawnGrants()
	require.Len(t, withdrawn, 1)
	require.Equal(t, applierProbeModule+".gadgets", withdrawn[0].GetObjectType())
	require.Equal(t, "update", withdrawn[0].GetVerb())
	require.Equal(t, iamv1.WithdrawnGrantSource_WITHDRAWN_GRANT_SOURCE_RULE_REFERENCE, withdrawn[0].GetSource())
	require.Equal(t, iamv1.WithdrawnGrantCause_WITHDRAWN_GRANT_CAUSE_CATALOG_RETIRED, withdrawn[0].GetCause())
	require.Empty(t, readRole(neighbor).GetWithdrawnGrants())
	require.Equal(t, []string{"update", domain.EditorDeleteVerb}, readRole(affected).GetEffectiveVerbs(),
		"CCR-16: отбор действия живого типа оставляет обе выдачи")

	t.Run("retired_type_preview", func(t *testing.T) {
		_, err := applier.Apply(ctx, probeManifest(widgets, spare))
		require.NoError(t, err)
		got := readRole(affected)
		require.Len(t, got.GetRules(), 1)
		require.Equal(t, []string{"update"}, got.GetRules()[0].GetVerbs())
		require.Empty(t, roleVerbs(affected))
		require.Empty(t, got.GetAuthoredVerbs(), "CCR-22: отставший снимок не возвращает отозванный глагол")
		require.Empty(t, got.GetEffectiveVerbs(), "CCR-15: квалификатор исчезает вместе с update")
		require.Empty(t, got.GetVerbNotes())

		_, err = applier.Apply(ctx, probeManifest(widgets, gadgets, spare))
		require.NoError(t, err)
		require.NoError(t, snapshot.Refresh(ctx))
		require.Empty(t, roleVerbs(affected))
		revived := readRole(affected)
		require.Len(t, revived.GetRules(), 1)
		require.Equal(t, []string{"update"}, revived.GetRules()[0].GetVerbs())
		require.Empty(t, revived.GetEffectiveVerbs(), "CCR-23: оживление каталога не возвращает выдачу роли")
	})
}
