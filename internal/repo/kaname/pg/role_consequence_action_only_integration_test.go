// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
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
	declare := func(t *testing.T, name string, rules domain.Rules) string {
		t.Helper()
		op, err := create.Execute(actor, domain.Role{
			AccountID: domain.AccountID(tenant.accountID),
			Name:      domain.RoleName(name),
			Rules:     rules,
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
	neighbor := declare(t, "ccr_list_gadgets", domain.Rules{
		{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{"list"}},
	})
	affected := declare(t, "ccr_update_gadgets", domain.Rules{
		{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{"update"}},
	})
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
		mixed := declare(t, "ccr_mixed_explicit", domain.Rules{
			{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{"get"}},
			{Module: applierProbeModule, Resources: []string{spare.Name}, Verbs: []string{"get", "list"}},
		})
		wildcard := declare(t, "ccr_mixed_wildcard", domain.Rules{
			{Module: applierProbeModule, Resources: []string{gadgets.Name, spare.Name}, Verbs: []string{"*"}},
		})
		const previewRoleName = "ccr_preview_responses"
		previewRoleID := declare(t, previewRoleName, domain.Rules{
			{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: []string{"get"}},
			{Module: applierProbeModule, Resources: []string{spare.Name}, Verbs: []string{"list"}},
		})
		require.Equal(t, []string{"get", "list"}, readRole(previewRoleID).GetAuthoredVerbs())
		require.Contains(t, readRole(wildcard).GetAuthoredVerbs(), "delete",
			"CCR-22: before retirement the wildcard includes a verb only the retiring type supplies")
		before := snapshot.Facts()

		_, err := applier.Apply(ctx, probeManifest(widgets, spare))
		require.NoError(t, err)
		for _, test := range []struct {
			id       string
			declared int32
		}{
			{mixed, 3},
			{wildcard, 2},
		} {
			got := readRole(test.id)
			require.Equal(t, []string{"get", "list"}, got.GetAuthoredVerbs())
			require.Equal(t, []string{"get", "list"}, got.GetEffectiveVerbs())
			require.Equal(t, iamv1.RoleHealth_ROLE_HEALTH_DEGRADED, got.GetHealth())
			require.Equal(t, test.declared, got.GetDeclaredSegments())
			require.EqualValues(t, 1, got.GetUnresolvedSegments())
		}
		var grants []string
		require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
			SELECT object_type || ':' || verb FROM kaname.role_verb
			WHERE role_id = $1 ORDER BY object_type, verb
		)`, wildcard).Scan(&grants))
		require.Equal(t, []string{applierProbeModule + ".spare:get", applierProbeModule + ".spare:list"}, grants)
		require.Same(t, before, snapshot.Facts(), "CCR-22: reads use the original catalog snapshot")

		got := readRole(affected)
		require.Len(t, got.GetRules(), 1)
		require.Equal(t, []string{"update"}, got.GetRules()[0].GetVerbs())
		require.Empty(t, roleVerbs(affected))
		require.Empty(t, got.GetAuthoredVerbs(), "CCR-22: отставший снимок не возвращает отозванный глагол")
		require.Empty(t, got.GetEffectiveVerbs(), "CCR-15: квалификатор исчезает вместе с update")
		require.Empty(t, got.GetVerbNotes())

		t.Run("CCR18_preview_across_responses", func(t *testing.T) {
			update := roleapp.NewUpdateRoleUseCase(repo, ops, snapshot)
			list := roleapp.NewListRolesUseCase(repo, snapshot).WithRelationStore(verdict)
			handler := roleapp.NewHandler(nil, update, nil, reader, list)

			getRole, err := handler.Get(actor, &iamv1.GetRoleRequest{RoleId: previewRoleID})
			require.NoError(t, err)
			page, err := handler.List(actor, &iamv1.ListRolesRequest{
				AccountId: tenant.accountID, Filter: `name="` + previewRoleName + `"`,
			})
			require.NoError(t, err)
			require.Len(t, page.GetRoles(), 1)

			const description = "Updated description after catalog withdrawal"
			op, err := handler.Update(actor, &iamv1.UpdateRoleRequest{
				RoleId: previewRoleID, Description: description,
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description"}},
			})
			require.NoError(t, err)
			require.NotEmpty(t, op.GetId())
			done := awaitOperation(t, ctx, ops, op.GetId())
			require.Nil(t, done.Error)
			var updated iamv1.Role
			require.NoError(t, done.Response.UnmarshalTo(&updated))
			require.Equal(t, description, updated.GetDescription())

			result, err := operationresolver.New(repo, snapshot, nil).Resolve(ctx, operations.Operation{
				ID:       done.ID,
				Metadata: done.Metadata,
			})
			require.NoError(t, err)
			require.Equal(t, operations.OutcomeDone, result.Outcome)
			var resolved iamv1.Role
			require.NoError(t, result.Response.UnmarshalTo(&resolved))

			for _, response := range []struct {
				method string
				role   *iamv1.Role
			}{
				{"Get", getRole}, {"List", page.GetRoles()[0]}, {"Update", &updated}, {"Resolve", &resolved},
			} {
				require.Equal(t, previewRoleID, response.role.GetId(), response.method)
				require.Equal(t, []string{"list"}, response.role.GetAuthoredVerbs(), response.method)
				require.Equal(t, []string{"list"}, response.role.GetEffectiveVerbs(), response.method)
			}
		})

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

// IAM-CCR-25. Ярусный create остаётся в превью при живом каталоге.
func TestCCR25_TierVerbStaysOnALiveCatalog(t *testing.T) {
	ctx, pool := catalogPool(t)
	widgets := probeResource("widgets", "get", "list", "update", "delete")
	gadgets := probeResource("gadgets", "get", "list", "update", "delete")
	spare := probeResource("spare", "get", "list")
	_, err := applierOver(t, pool).Apply(ctx, probeManifest(widgets, gadgets, spare))
	require.NoError(t, err)

	catRepo := kanamepg.NewCatalogRepo(pool)
	halves, err := catRepo.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	require.Contains(t, halves.Live.Verbs, catalog.VerbRow{
		Module: applierProbeModule, Resource: gadgets.Name, Verb: "create", PerObject: false,
	})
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
	verdict := authzcascade.WrapAdmitted(relverdict.NewAsker(pool), personmarks.New(pool))
	reader := roleapp.NewGetRoleUseCase(repo, snapshot).WithRelationStore(verdict)
	handler := roleapp.NewHandler(nil, nil, nil, reader, nil)

	objectType := applierProbeModule + "." + gadgets.Name
	listGrant := []string{objectType + ":list"}
	for _, test := range []struct {
		name           string
		verbs          []string
		grants         []string
		unresolvedVerb string
		health         iamv1.RoleHealth
	}{
		{"T_list_and_create", []string{"list", "create"}, listGrant, "create", iamv1.RoleHealth_ROLE_HEALTH_DEGRADED},
		{"U_create", []string{"create"}, nil, "create", iamv1.RoleHealth_ROLE_HEALTH_EMPTY},
		{"E_list", []string{"list"}, listGrant, "", iamv1.RoleHealth_ROLE_HEALTH_HEALTHY},
	} {
		t.Run(test.name, func(t *testing.T) {
			rules := domain.Rules{{Module: applierProbeModule, Resources: []string{gadgets.Name}, Verbs: test.verbs}}
			op, err := create.Execute(actor, domain.Role{
				AccountID: domain.AccountID(tenant.accountID),
				Name:      domain.RoleName("ccr_25_" + strings.ToLower(test.name)),
				Rules:     rules,
			})
			require.NoError(t, err)
			require.NotNil(t, op)
			done := awaitOperation(t, ctx, ops, op.ID)
			require.Nil(t, done.Error)
			var meta iamv1.CreateRoleMetadata
			require.NoError(t, done.Metadata.UnmarshalTo(&meta))
			id := domain.RoleID(meta.GetRoleId())

			got, err := handler.Get(actor, &iamv1.GetRoleRequest{RoleId: string(id)})
			require.NoError(t, err)
			require.Equal(t, test.verbs, got.GetAuthoredVerbs())
			require.Equal(t, test.health, got.GetHealth())
			require.Empty(t, got.GetWithdrawnGrants())

			var grants []string
			require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
				SELECT object_type || ':' || verb FROM kaname.role_verb
				WHERE role_id = $1 ORDER BY object_type, verb
			)`, id).Scan(&grants))
			require.ElementsMatch(t, test.grants, grants)

			rd, err := repo.Reader(ctx)
			require.NoError(t, err)
			defer func() { _ = rd.Rollback(ctx) }()
			segments := domain.SegmentsOf(id, rules)
			unresolved, err := rd.Roles().UnresolvedSegments(ctx, segments)
			require.NoError(t, err)
			var wantUnresolved []domain.RoleSegment
			if test.unresolvedVerb != "" {
				wantUnresolved = []domain.RoleSegment{{RoleID: id, ObjectType: objectType, Verb: test.unresolvedVerb}}
			}
			require.Equal(t, wantUnresolved, unresolved[id])
			require.EqualValues(t, len(segments), got.GetDeclaredSegments())
			require.EqualValues(t, len(wantUnresolved), got.GetUnresolvedSegments())
		})
	}
}
