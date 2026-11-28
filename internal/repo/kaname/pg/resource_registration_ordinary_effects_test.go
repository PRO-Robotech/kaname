// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRegistrationAbsentGrantDestinationRequiresHeldOwner(t *testing.T) {
	_, _, program := registrationSemanticProgramFixture(t)
	scope := program.After.Scopes[0]
	project := domain.ScopeAnchor{Type: "project", ID: scope.Project}
	account := domain.ScopeAnchor{Type: "account", ID: scope.Account}
	toProject := authzmodel.EffectHop{From: "registry_registry", Pointer: "project", To: "project"}
	toAccount := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	next := granteffect.ResourceRegistrationImage{
		Object: domain.MirrorObject{ParentAccountIDs: []string{account.ID}},
		Ancestors: []granteffect.RegistrationAncestor{
			{Path: []authzmodel.EffectHop{toProject}, Object: domain.MirrorObject{
				ObjectType: domain.ScopeTypeProjectDotted, ObjectID: project.ID, ParentAccountIDs: []string{account.ID},
			}},
			{Path: []authzmodel.EffectHop{toProject, toAccount}, Object: domain.MirrorObject{
				ObjectType: domain.ScopeTypeAccountDotted, ObjectID: account.ID,
			}},
		},
	}
	require.Equal(t, []domain.ScopeAnchor{account}, registrationDestinationAccounts(next, program.After.Scopes))

	next.Ancestors[1].Path = []authzmodel.EffectHop{toAccount}
	require.Empty(t, registrationDestinationAccounts(next, program.After.Scopes))
	next.Ancestors[1].Path = []authzmodel.EffectHop{toProject, toAccount}
	next.Ancestors[0].Object.ParentAccountIDs = []string{"acc_other-----------"}
	require.Empty(t, registrationDestinationAccounts(next, program.After.Scopes))
	next.Ancestors[0].Object.ParentAccountIDs = []string{account.ID}
	next.Object.ParentProjectID = "prj_other-----------"
	require.Empty(t, registrationDestinationAccounts(next, program.After.Scopes))
	next.Object.ParentProjectID = ""
	next.Object.ParentAccountIDs = []string{"acc_other-----------"}
	require.Empty(t, registrationDestinationAccounts(next, program.After.Scopes))
}

func TestOrdinaryRegistrationGrantRequiresAbsentOrSameScopeOld(t *testing.T) {
	_, _, program := registrationSemanticProgramFixture(t)
	require.False(t, program.absentGrantDestinationEligible())
	program.Before.Mirror = json.RawMessage("null")
	require.True(t, program.absentGrantDestinationEligible())

	program.Before.Scopes[0].Account = "acc_other-----------"
	require.False(t, program.absentGrantDestinationEligible())
	program.Before.Scopes = []registrationProgramScope{}
	require.False(t, program.absentGrantDestinationEligible(), "an unexplained prior source is not first registration")

	program.Before.Edges = []registrationProgramEdge{}
	program.Before.Facts = []registrationProgramFact{}
	program.Before.Retirements = []registrationReceiptRetirement{}
	require.True(t, program.absentGrantDestinationEligible())
	program.Before.Retirements = append(program.Before.Retirements, registrationReceiptRetirement{})
	require.False(t, program.absentGrantDestinationEligible())
}

func TestOrdinaryRegistrationDeduplicatesOnlyCoveredRolelessClusterHolder(t *testing.T) {
	at := time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC)
	until := at.Add(time.Hour)
	later := until.Add(time.Second)
	census := &ordinaryRegistrationEffectCensus{at: at}
	holder := initialRegistrationRelationGrant{
		source: granteffect.Direct{
			ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin",
			Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_admin-----------"},
		},
		binding: domain.AccessBinding{Status: domain.AccessBindingStatusActive, ExpiresAt: &until},
		folded:  true,
		emitted: true,
	}
	inherited := map[domain.MembershipTuple]*time.Time{initialRelationTuple(holder.source): &until}
	require.True(t, census.canonicalClusterEffectCovers(holder, inherited))
	for _, tc := range []struct {
		name string
		edit func(*initialRegistrationRelationGrant)
	}{
		{"different recipient", func(g *initialRegistrationRelationGrant) { g.source.Recipient.ID = "usr_other-----------" }},
		{"authored role", func(g *initialRegistrationRelationGrant) { g.binding.RoleID = "rol_authored--------" }},
		{"conditional", func(g *initialRegistrationRelationGrant) { g.source.Condition.Name = "expires_at" }},
		{"not folded", func(g *initialRegistrationRelationGrant) { g.folded = false }},
		{"not emitted", func(g *initialRegistrationRelationGrant) { g.emitted = false }},
		{"pending", func(g *initialRegistrationRelationGrant) { g.binding.Status = domain.AccessBindingStatusPending }},
		{"expired", func(g *initialRegistrationRelationGrant) { g.binding.ExpiresAt = &at }},
		{"outlives canonical grant", func(g *initialRegistrationRelationGrant) { g.binding.ExpiresAt = &later }},
		{"permanent", func(g *initialRegistrationRelationGrant) { g.binding.ExpiresAt = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			twin := holder
			tc.edit(&twin)
			require.False(t, census.canonicalClusterEffectCovers(twin, inherited))
		})
	}
}
