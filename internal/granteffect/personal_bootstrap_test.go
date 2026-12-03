// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func personalBootstrapBundle(t *testing.T) *Bundle {
	t.Helper()
	rows := accountCreationRows()
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "user", ObjectType: "iam_user", ParentTypes: []string{"account"}, ParentNames: []string{"account"}})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "user", Verb: "get", PerObject: true})
	b, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	return b
}

func personalBootstrapAccount() domain.Account {
	return domain.Account{ID: "acc-personal", Name: "personal-cloud-abc123", OwnerUserID: "usr-person"}
}

func personalBootstrapHolder(id string) domain.Subject {
	return domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(id)}
}

func TestPersonalBootstrapFreshPointers(t *testing.T) {
	b := personalBootstrapBundle(t)
	a := personalBootstrapAccount()
	user := domain.User{ID: a.OwnerUserID, AccountID: a.ID, InviteStatus: domain.InviteStatusActive}
	image, err := b.PreparePersonalBootstrap(user, false, false, false, nil, a, "prj-new", "acb-owner", "acb-admin")
	require.NoError(t, err)
	reader := personalBootstrapHolder("usr-reader")
	direct := Direct{SourceID: "cluster-source", ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin", Recipient: reader}
	delta := completeMetadata(t, image.Direct(direct, NewProofBudget()))
	require.Empty(t, delta.Before.Effects())
	routes := map[string]map[string]bool{}
	for _, e := range delta.After.Effects() {
		var focal string
		var path []string
		for _, c := range e.Constraints {
			if len(c.Path) == 0 && c.Type == e.Type && len(c.Region.Objects.IDs) == 1 {
				focal = c.Region.Objects.IDs[0]
			}
			if c.Type == "cluster" {
				for _, hop := range c.Path {
					path = append(path, hop.Pointer)
				}
			}
		}
		require.NotEmpty(t, focal)
		if routes[focal] == nil {
			routes[focal] = map[string]bool{}
		}
		routes[focal][strings.Join(path, "/")] = true
	}
	require.Equal(t, map[string]map[string]bool{
		"acc-personal": {"cluster": true},
		"prj-new":      {"cluster": true, "account/cluster": true},
		"usr-person":   {"account/cluster": true},
		"acb-owner":    {"account/cluster": true},
		"acb-admin":    {"project/cluster": true, "project/account/cluster": true},
	}, routes)

	// A user who can sign in may now exercise an existing grant outside
	// every new coordinate, including both its action and full scope.
	foreign := Direct{SourceID: "existing-owner", ObjectType: "account", ObjectID: "acc-foreign", Relation: "owner", Recipient: personalBootstrapHolder("usr-person")}
	delta = completeMetadata(t, image.Direct(foreign, NewProofBudget()))
	require.Empty(t, delta.Before.Effects())
	require.ElementsMatch(t, b.CompileDirect(foreign).Effects(), delta.After.Effects())
	foreign.Recipient = reader
	require.False(t, image.Direct(foreign, NewProofBudget()).After.Complete())
}

func TestPersonalBootstrapInvitationPreservesNativeScopeAndAddsModelPointer(t *testing.T) {
	b := personalBootstrapBundle(t)
	a := personalBootstrapAccount()
	old := []domain.Account{
		{ID: "acc-primary", Labels: domain.Labels{}, AccessLabels: domain.Labels{}},
		{ID: "acc-other", Labels: domain.Labels{}, AccessLabels: domain.Labels{}},
	}
	u := domain.User{ID: a.OwnerUserID, AccountID: old[0].ID, InvitedBy: "usr-inviter", InviteStatus: domain.InviteStatusPending,
		Labels: domain.Labels{"team": "blue"}, AccessLabels: domain.Labels{}}
	image, err := b.PreparePersonalBootstrap(u, true, false, false, old, a, "prj-new", "acb-owner", "acb-admin")
	require.NoError(t, err)
	u.Labels["team"] = "red"
	src := binding(domain.Rule{Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"}})
	src.Recipient = personalBootstrapHolder("usr-reader")
	src.Subjects = []domain.Subject{src.Recipient}
	src.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.user", ID: string(u.ID)}}}
	for _, account := range old {
		src.Scope = domain.ScopeAnchor{Type: "account", ID: string(account.ID)}
		delta := completeMetadata(t, image.Binding(src, NewProofBudget()))
		require.NotEmpty(t, delta.Before.Effects())
		require.NotEmpty(t, delta.After.Effects())
	}
	src.Scope.ID = string(a.ID)
	delta := completeMetadata(t, image.Binding(src, NewProofBudget()))
	require.Empty(t, delta.Before.Effects())
	require.Empty(t, delta.After.Effects(), "the invited user has no native personal membership")
	owner := Direct{SourceID: "personal-owner", ObjectType: "account", ObjectID: string(a.ID), Relation: "owner", Recipient: src.Recipient}
	delta = completeMetadata(t, image.Direct(owner, NewProofBudget()))
	for _, effect := range delta.Before.Effects() {
		require.NotEqual(t, "iam_user", effect.Type)
	}
	reached := false
	for _, effect := range delta.After.Effects() {
		reached = reached || effect.Type == "iam_user" && effect.Action == (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"})
	}
	require.True(t, reached, "the emitted personal-account pointer reaches the existing user")

	src.Scope.ID = "acc-unrelated"
	src.Target = domain.AccessTarget{AllInScope: true}
	for _, holder := range []domain.Subject{personalBootstrapHolder("usr-person"), {Type: domain.SubjectTypeGroup, ID: "grp-grant"}} {
		src.Recipient, src.Subjects = holder, []domain.Subject{holder}
		delta = completeMetadata(t, image.Binding(src, NewProofBudget()))
		require.Empty(t, delta.Before.Effects())
		require.ElementsMatch(t, b.Compile(src).Effects(), delta.After.Effects())
		require.NotEmpty(t, delta.After.Effects())
	}
	for _, class := range []domain.SubjectID{domain.ClassAnonymous, domain.ClassAuthenticated} {
		require.True(t, image.mayAdmit(domain.Subject{Type: domain.SubjectTypeSystemClass, ID: class}))
	}
	src.Role = domain.Role{ID: domain.OwnerRoleID, IsSystem: true, Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}
	require.False(t, image.Binding(src, NewProofBudget()).After.Complete(), "a bounded focal wildcard cannot confirm whole-speaker admission")
	require.False(t, image.Direct(owner, &ProofBudget{}).After.Complete())
}

func TestPersonalBootstrapInvalidImage(t *testing.T) {
	b := personalBootstrapBundle(t)
	a := personalBootstrapAccount()
	primary := domain.Account{ID: "acc-primary", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	u := domain.User{ID: a.OwnerUserID, AccountID: primary.ID, InvitedBy: "usr-inviter", InviteStatus: domain.InviteStatusPending, Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	for _, previous := range [][]domain.Account{nil, {}, {primary, primary}, {primary, a}} {
		_, err := b.PreparePersonalBootstrap(u, true, false, false, previous, a, "prj-new", "acb-owner", "acb-admin")
		require.Error(t, err)
	}
	_, err := b.PreparePersonalBootstrap(u, true, false, false, []domain.Account{primary}, a, "prj-new", "acb-owner", "acb-owner")
	require.Error(t, err)
	_, err = b.PreparePersonalBootstrap(u, true, false, true, []domain.Account{primary}, a, "prj-new", "acb-owner", "acb-admin")
	require.Error(t, err, "a service invitation has no human inviter")
	u.InvitedBy = ""
	_, err = b.PreparePersonalBootstrap(u, true, false, false, []domain.Account{primary}, a, "prj-new", "acb-owner", "acb-admin")
	require.Error(t, err, "a missing human inviter requires private service origin")
	_, err = b.PreparePersonalBootstrap(u, true, false, true, []domain.Account{primary}, a, "prj-new", "acb-owner", "acb-admin")
	require.NoError(t, err)
	a.Name = "ordinary-name"
	_, err = b.PreparePersonalBootstrap(u, true, false, true, []domain.Account{primary}, a, "prj-new", "acb-owner", "acb-admin")
	require.Error(t, err)
}

func TestPersonalBootstrapHeldAbsenceOfGroupMembership(t *testing.T) {
	b := personalBootstrapBundle(t)
	a := personalBootstrapAccount()
	u := domain.User{ID: a.OwnerUserID, AccountID: a.ID, InviteStatus: domain.InviteStatusActive}
	group := domain.Subject{Type: domain.SubjectTypeGroup, ID: "grp-writers"}
	clusterRight := Direct{SourceID: "cluster-writer", ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "fga_writer", Recipient: group}

	unknown, err := b.PreparePersonalBootstrap(u, false, false, false, nil, a, "prj-new", "acb-owner", "acb-admin")
	require.NoError(t, err)
	whole := completeMetadata(t, unknown.Direct(clusterRight, NewProofBudget()))
	require.NotEmpty(t, whole.After.Effects())

	withoutMembership, err := b.PreparePersonalBootstrap(u, false, true, false, nil, a, "prj-new", "acb-owner", "acb-admin")
	require.NoError(t, err)
	noNewUse := completeMetadata(t, withoutMembership.Direct(clusterRight, NewProofBudget()))
	require.Empty(t, noNewUse.After.Effects())

	reader := binding(domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	reader.Scope = domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	reader.Recipient, reader.Subjects = group, []domain.Subject{group}
	delta := completeMetadata(t, withoutMembership.Binding(reader, NewProofBudget()))
	require.Empty(t, delta.Before.Effects())
	require.NotEmpty(t, delta.After.Effects(), "existing group members would gain access to the personal account")
}
