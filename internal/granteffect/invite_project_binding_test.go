// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"slices"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func inviteProjectBindingFixture(t *testing.T) (*Bundle, domain.AccessBinding, domain.Project, domain.Account) {
	t.Helper()
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, accountCreationRows(), ProjectorVersion)
	require.NoError(t, err)
	account := domain.Account{ID: "acc-invite", Labels: domain.Labels{}, AccessLabels: domain.Labels{"tier": "internal"}}
	project := domain.Project{ID: "prj-invite", AccountID: account.ID, Labels: domain.Labels{"team": "blue"}, AccessLabels: domain.Labels{}}
	binding := domain.AccessBinding{ID: "acb-invite", ResourceType: "project", ResourceID: string(project.ID), Target: domain.AccessTarget{AllInScope: true}}
	return bundle, binding, project, account
}

func TestInviteProjectBindingSpecializesImmediateAndTransitivePointers(t *testing.T) {
	bundle, proposed, project, account := inviteProjectBindingFixture(t)
	for _, directProjectCluster := range []bool{false, true} {
		image, err := bundle.PrepareInviteProjectBinding(proposed, project, account, domain.ClusterSingletonID, directProjectCluster)
		require.NoError(t, err)
		source := Direct{SourceID: "cluster-admin", ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin",
			Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-admin"}}
		delta := completeMetadata(t, image.Direct(source))
		require.Empty(t, delta.Before.Effects())
		require.NotEmpty(t, delta.After.Effects())
		got := map[string]bool{}
		for _, effect := range delta.After.Effects() {
			require.Equal(t, "iam_access_binding", effect.Type)
			require.Len(t, effect.Constraints, 2)
			ancestor, root := effect.Constraints[0], effect.Constraints[1]
			require.Empty(t, root.Path)
			require.Equal(t, []string{string(proposed.ID)}, root.Region.Objects.IDs)
			require.Equal(t, []string{domain.ClusterSingletonID}, ancestor.Region.Objects.IDs)
			route := ""
			for _, hop := range ancestor.Path {
				route += "/" + hop.Pointer
			}
			got[route] = true
		}
		want := map[string]bool{"/project/account/cluster": true}
		if directProjectCluster {
			want["/project/cluster"] = true
		}
		require.Equal(t, want, got)
	}
}

func TestInviteProjectBindingSpecializesHeldAndProposedSelectors(t *testing.T) {
	bundle, proposed, project, account := inviteProjectBindingFixture(t)
	image, err := bundle.PrepareInviteProjectBinding(proposed, project, account, domain.ClusterSingletonID, true)
	require.NoError(t, err)
	// The capture owns a copy of the held metadata.
	project.Labels["team"] = "green"
	account.AccessLabels["tier"] = "public"
	scope := domain.ScopeAnchor{Type: "project", ID: string(project.ID)}
	explicit := domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, ResourceNames: []string{string(proposed.ID)}, Verbs: []string{"get"}}
	for _, tc := range []struct {
		name  string
		rule  domain.Rule
		scope domain.ScopeAnchor
		want  bool
	}{
		{"exact-project-object", explicit, scope, true},
		{"foreign-project", explicit, domain.ScopeAnchor{Type: "project", ID: "prj-other"}, false},
		{"ordinary-object-label", domain.Rule{Module: "iam", Resources: explicit.Resources, MatchLabels: map[string]string{"team": "blue"}, Verbs: explicit.Verbs}, scope, false},
		{"protected-object-label", domain.Rule{Module: "iam", Resources: explicit.Resources, MatchAccessLabels: map[string]string{"tier": "internal"}, Verbs: explicit.Verbs},
			domain.ScopeAnchor{Type: "account", ID: string(account.ID)}, false},
		{"held-project-label", domain.Rule{Module: "iam", Resources: []string{"project"}, MatchLabels: map[string]string{"team": "blue"}, Verbs: explicit.Verbs,
			Children: []domain.Rule{{Resources: explicit.Resources, Verbs: explicit.Verbs}}}, scope, true},
		{"held-account-access-label", domain.Rule{Module: "iam", Resources: []string{"account"}, MatchAccessLabels: map[string]string{"tier": "internal"}, Verbs: explicit.Verbs,
			Children: []domain.Rule{{Resources: explicit.Resources, Verbs: explicit.Verbs}}}, domain.ScopeAnchor{Type: "account", ID: string(account.ID)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := binding(tc.rule)
			source.Scope, source.Subjects = tc.scope, []domain.Subject{source.Recipient}
			delta := completeMetadata(t, image.Binding(source))
			require.Empty(t, delta.Before.Effects())
			if !tc.want {
				require.Empty(t, delta.After.Effects())
				return
			}
			require.NotEmpty(t, delta.After.Effects())
			for _, effect := range delta.After.Effects() {
				require.Equal(t, "iam_access_binding", effect.Type)
				require.True(t, slices.ContainsFunc(effect.Constraints, func(c Constraint) bool {
					return len(c.Path) == 0 && c.Region.Objects.Kind == grantcoverage.ObjectIDs && slices.Equal(c.Region.Objects.IDs, []string{string(proposed.ID)})
				}))
			}
		})
	}
}

func TestInviteProjectBindingChecksPlatformWildcardAndSourceCoordinates(t *testing.T) {
	bundle, proposed, project, account := inviteProjectBindingFixture(t)
	image, err := bundle.PrepareInviteProjectBinding(proposed, project, account, domain.ClusterSingletonID, false)
	require.NoError(t, err)
	source := binding(domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}})
	source.Scope.ID = string(account.ID)
	source.Role.ID, source.Role.IsSystem, source.CapabilityVersion = domain.OwnerRoleID, true, 0
	source.Subjects = []domain.Subject{source.Recipient}
	wildcard := completeMetadata(t, image.Binding(source))
	require.Empty(t, wildcard.Before.Effects())
	require.True(t, slices.ContainsFunc(wildcard.After.Effects(), func(e Effect) bool {
		return e.Type == "iam_access_binding" && e.Provenance.Primitive == "object_rule"
	}))

	source.Role.Rules = append(source.Role.Rules, domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"}})
	require.False(t, image.Binding(source).After.Complete(), "a different wildcard needs a separate whole-effect proof")
	source.Subjects = nil
	require.False(t, image.Binding(source).After.Complete())
	foreign := Direct{SourceID: "foreign-account", ObjectType: "account", ObjectID: "acc-other", Relation: "owner", Recipient: source.Recipient}
	require.False(t, image.Direct(foreign).After.Complete())

	proposed.AccessLabels = domain.Labels{"tier": "internal"}
	_, err = bundle.PrepareInviteProjectBinding(proposed, project, account, domain.ClusterSingletonID, false)
	require.Error(t, err)
}
