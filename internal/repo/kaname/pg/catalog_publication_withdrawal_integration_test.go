// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzplan"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestCatalogPublicationNotifiesOnlyUncoveredRoleSources(t *testing.T) {
	fixture := newClusterParticipantFixture(t, false)
	rig, owner := fixture.r, lifecycleOwner(fixture.r)
	ctx := rig.ctx
	fullContractActivate(t, rig)
	active, err := owner.BootstrapCatalogPublication(ctx, rig.bundle, nil)
	require.NoError(t, err)
	reader := kanamepg.NewCatalogRepo(rig.runtime)
	const maxBytes = 8192
	declaration := func(revision int, sourceList string) []byte {
		return []byte(fmt.Sprintf(`apiVersion: iam/v1
module: erp
revision: %d
resources:
  - name: contract
    objectType: erp_contract
    parents: [project]
    producer: authored
    verbs:
      - {name: sign, class: update}
      - {name: approve, class: update, from: [%s]}
`, revision, sourceList))
	}

	snapshot, err := reader.LoadActivePublication(ctx)
	require.NoError(t, err)
	pinned, err := authzsnapshot.WithContext(fixture.ctx(), &snapshot)
	require.NoError(t, err)
	contract, err := kanamepg.NewPublishedFullWriterContract(pinned, rig.repo, active)
	require.NoError(t, err)
	writer, err := kanamepg.NewCatalogWriteRepo(rig.runtime).WithFullWriterContract(contract)
	require.NoError(t, err)
	original := declaration(1, "super_admin, v_sign")
	initial, err := modulecatalog.PlanCatalogPublication(pinned, writer, "erp", original, maxBytes)
	require.NoError(t, err)
	_, err = modulecatalog.ApplyCatalogPublication(pinned, writer, "erp", original, maxBytes, initial.StateToken)
	require.NoError(t, err)
	active, err = owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	advanced, err := owner.AdvanceNextCatalogPublication(ctx, active)
	require.NoError(t, err)
	require.True(t, advanced)

	snapshot, err = reader.LoadActivePublication(ctx)
	require.NoError(t, err)
	pinned, err = authzsnapshot.WithContext(fixture.ctx(), &snapshot)
	require.NoError(t, err)
	contract, err = kanamepg.NewPublishedFullWriterContract(pinned, rig.repo, active)
	require.NoError(t, err)
	writer, err = kanamepg.NewCatalogWriteRepo(rig.runtime).WithFullWriterContract(contract)
	require.NoError(t, err)
	roleRepo, err := rig.repo.WithFullWriterContract(contract)
	require.NoError(t, err)
	seed, err := roleRepo.InstallationAuthorityWriter(pinned, kaname.AuthorityRole)
	require.NoError(t, err)
	defer func() { _ = seed.Rollback(ctx) }()

	newRole := func(name domain.RoleName, rules domain.Rules) domain.RoleID {
		t.Helper()
		perms, err := domain.CompileRules(rules)
		require.NoError(t, err)
		role, err := seed.RolesW().Insert(pinned, domain.Role{
			ID: domain.RoleID(ids.NewID(domain.PrefixRole)), AccountID: domain.AccountID(rig.a),
			Name: name, Rules: rules, Permissions: perms,
		})
		require.NoError(t, err)
		require.NoError(t, seed.RolesW().ReplaceRuleRefs(pinned, role.ID, domain.RuleRefsOf(rules)))
		selectors := rules.MaterializingSelectors()
		require.NoError(t, seed.RolesW().ReplaceRoleVerbs(pinned, role.ID, snapshot.Facts.RoleVerbsFromSelectors(selectors, domain.TenantPolicy())))
		require.NoError(t, seed.RolesW().ReplaceRuleSelectors(pinned, role.ID, snapshot.Facts.GrantSelectors(selectors, domain.TenantPolicy())))
		return role.ID
	}
	rule := func(action string, names ...string) domain.Rule {
		return domain.Rule{Module: "erp", Resources: []string{"contract"}, Verbs: []string{action}, ResourceNames: names}
	}
	uncovered := newRole("rule_source_uncovered", domain.Rules{rule("sign", "a", "b"), rule("approve", "z")})
	covered := newRole("rule_source_covered", domain.Rules{rule("sign", "a", "b"), rule("approve", "a"), rule("approve", "b")})
	require.NoError(t, seed.Commit(ctx))

	signGrantsApproval := func(s authzsnapshot.Snapshot) bool {
		t.Helper()
		plan, err := s.Plans.Plan("erp_contract", "v_approve")
		require.NoError(t, err)
		return slices.ContainsFunc(plan.Atoms, func(a authzplan.Atom) bool {
			return a.Kind == authzplan.AtomBinding && a.Relation == "v_sign"
		})
	}
	require.True(t, signGrantsApproval(snapshot))
	revocation := declaration(2, "super_admin")
	narrowed, err := modulecatalog.PlanCatalogPublication(pinned, writer, "erp", revocation, maxBytes)
	require.NoError(t, err)
	require.Equal(t, snapshot.CatalogID, narrowed.Model.CatalogID)
	require.NotEqual(t, snapshot.Digest, narrowed.Model.Digest)

	updated := func(id domain.RoleID) []catalogConsequenceRoleEvent {
		t.Helper()
		return readCatalogConsequenceRoleEvents(t, ctx, rig.admin, string(id), "UPDATED")
	}
	abort := errors.New("отказ после подписки и аудита")
	rollback := publicationRollbackRunner{CatalogPublicationTxRunner: writer, failure: abort}
	_, err = modulecatalog.ApplyCatalogPublication(pinned, rollback, "erp", revocation, maxBytes, narrowed.StateToken)
	require.ErrorIs(t, err, abort)
	require.Empty(t, updated(uncovered))
	require.Empty(t, updated(covered))

	_, err = modulecatalog.ApplyCatalogPublication(pinned, writer, "erp", revocation, maxBytes, narrowed.StateToken)
	require.NoError(t, err)
	created := readCatalogConsequenceRoleEvents(t, ctx, rig.admin, string(uncovered), "CREATED")
	require.Len(t, created, 1)
	require.Equal(t, created, updated(uncovered))
	require.Empty(t, updated(covered))
	active, err = owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	advanced, err = owner.AdvanceNextCatalogPublication(ctx, active)
	require.NoError(t, err)
	require.True(t, advanced)
	snapshot, err = reader.LoadActivePublication(ctx)
	require.NoError(t, err)
	require.False(t, signGrantsApproval(snapshot))
	require.ElementsMatch(t, []string{"sign", "approve"}, snapshot.Facts.VerbsOfType("erp_contract"))

	pinned, err = authzsnapshot.WithContext(fixture.ctx(), &snapshot)
	require.NoError(t, err)
	contract, err = kanamepg.NewPublishedFullWriterContract(pinned, rig.repo, active)
	require.NoError(t, err)
	writer, err = kanamepg.NewCatalogWriteRepo(rig.runtime).WithFullWriterContract(contract)
	require.NoError(t, err)
	_, err = modulecatalog.ApplyCatalogPublication(pinned, writer, "erp", revocation, maxBytes, narrowed.StateToken)
	require.NoError(t, err)
	require.Equal(t, created, updated(uncovered))
	require.Empty(t, updated(covered))
}
