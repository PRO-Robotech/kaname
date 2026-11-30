// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockHeldSourcesUseOneFinalClock(t *testing.T) {
	issued := time.Unix(1700000000, 0).UTC()
	until := issued.Add(time.Second)
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-held------------"}
	group := domain.Subject{Type: domain.SubjectTypeGroup, ID: "grp-held------------"}
	role := domain.Role{ID: "rol-held------------"}
	direct := grantsource.BindingSource{
		Binding:   domain.AccessBinding{ID: "acb-direct----------", Status: domain.AccessBindingStatusActive, RoleID: role.ID, ExpiresAt: &until},
		Recipient: target, Role: &role,
	}
	inherited := grantsource.BindingSource{
		Binding:   domain.AccessBinding{ID: "acb-inherited-------", Status: domain.AccessBindingStatusActive, System: true, GrantedRelation: "viewer"},
		Recipient: group,
	}
	s := &userUnblockHeldSources{
		target: target, cutoff: issued,
		population: grantsource.RestorePopulation{Bindings: []grantsource.BindingSource{direct, inherited}},
		cluster: &serviceAccountStateClusterGrant{
			present: true, id: "cag_0000000000000he1d", grantedUntil: pgtype.Timestamptz{Time: until, Valid: true},
		},
		projections: map[domain.RoleID]restoreRoleProjection{role.ID: {checkpoint: granteffect.ProjectionCheckpoint{ModelID: "held"}}},
	}
	fact := restoreStandingFact{"account", "acc-held", "editor", "user:usr-held------------"}
	s.standing = []restoreStandingFact{fact}
	s.materialized.facts = []serviceAccountMaterializedSource{{
		binding: direct.Binding.ID, objectType: fact.objectType, objectID: fact.objectID,
		relation: fact.relation, subject: fact.subject, factState: "held",
	}}
	_, err := s.sourcesAt(issued)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	before, err := s.sourcesAt(until.Add(-time.Microsecond))
	require.NoError(t, err)
	require.Equal(t, []grantsource.BindingSource{direct, inherited}, before.bindings)
	require.Equal(t, "held", before.projections[role.ID].ModelID)
	require.Equal(t, kaname.CanonicalClusterAdmin, before.direct[1].SourceKind)
	require.Equal(t, &until, before.direct[1].ExpiresAt)

	expired, err := s.sourcesAt(until)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "expired source still has a standing native fact")
	require.Nil(t, expired)
	s.standing = nil
	s.materialized.facts[0].factState = ""
	after, err := s.sourcesAt(until)
	require.NoError(t, err)
	require.Equal(t, []grantsource.BindingSource{inherited}, after.bindings)
	require.Empty(t, after.projections)
	require.Len(t, after.direct, 1)
	require.Equal(t, kaname.CanonicalUserSelf, after.direct[0].SourceKind)
}

func TestUserUnblockStaticProjectAdminRequiresOwnedParentAndBindingLedger(t *testing.T) {
	const owned = domain.AccountID("acc00000000000000001")
	const foreign = domain.AccountID("acc00000000000000002")
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr00000000000000001"}
	speaker := domain.FGASubjectRef(string(target.Type), string(target.ID))
	project := domain.ScopeAnchor{Type: "project", ID: "prj00000000000000001"}
	role := domain.Role{ID: domain.ClusterAdminRoleID, ClusterID: domain.ClusterSingletonID, IsSystem: true,
		Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}
	source := grantsource.BindingSource{Recipient: target, Role: &role, Binding: domain.AccessBinding{
		ID: "acb00000000000000001", RoleID: role.ID, Status: domain.AccessBindingStatusActive,
		Scope: domain.ScopeProject, ResourceType: domain.ResourceType(project.Type), ResourceID: project.ID,
		SubjectType: target.Type, SubjectID: target.ID, Subjects: []domain.Subject{target},
		Target: domain.AccessTarget{AllInScope: true},
	}}
	scope := userUnblockPhysicalScope{Home: owned, Accounts: []struct {
		userUnblockRowProof
		ID   domain.AccountID
		Owns bool
	}{{ID: owned, Owns: true}, {ID: foreign}}}
	cutoff := time.Unix(1700000000, 0).UTC()
	for _, tc := range []struct {
		name         string
		parent       domain.AccountID
		bindingLevel bool
		wantStatic   bool
	}{
		{name: "owned parent and binding-level ledger", parent: owned, bindingLevel: true, wantStatic: true},
		{name: "foreign parent", parent: foreign, bindingLevel: true},
		{name: "member-level ledger", parent: owned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := serviceAccountMaterializedSource{
				binding: source.Binding.ID, subject: speaker, objectType: project.Type, objectID: project.ID, relation: "admin",
				ledgerState: "held ledger", factState: "held fact", account: tc.parent, bindingLevel: tc.bindingLevel,
			}
			s := &userUnblockHeldSources{
				target: target, cutoff: cutoff, scope: scope,
				population:   grantsource.RestorePopulation{Bindings: []grantsource.BindingSource{source}},
				projections:  map[domain.RoleID]restoreRoleProjection{role.ID: {checkpoint: granteffect.ProjectionCheckpoint{ModelID: "held"}}},
				materialized: serviceAccountRestoreMaterialized{facts: []serviceAccountMaterializedSource{row}},
				standing:     []restoreStandingFact{{objectType: project.Type, objectID: project.ID, relation: "admin", subject: speaker}},
			}

			ordinary := s.captureStaticRoles()
			static, ok := s.staticRoles[source.Binding.ID]
			require.Equal(t, tc.wantStatic, ok)
			if ok {
				require.Equal(t, project, static.Scope)
				require.Equal(t, role.ID, static.Role)
			}
			require.Equal(t, s.materialized, ordinary, "project admin must still be validated as a physical fact")
			require.Empty(t, s.ownerLedger, "only the structural account owner fact has separate direct coverage")

			decision, err := s.sourcesAt(cutoff.Add(time.Second))
			require.NoError(t, err)
			require.Equal(t, []serviceAccountMaterializedSource{row}, decision.folded, "project admin still requires the folded Grant proof")
		})
	}
}
