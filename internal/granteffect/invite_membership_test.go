// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestInviteSpecializesMembershipOnPerson(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources[0].ParentTypes = []string{"cluster"}
	rows.Live.Resources[0].ParentNames = []string{"cluster"}
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "user", ObjectType: "iam_user", ParentTypes: []string{"account"}, ParentNames: []string{"account"}})
	rows.Live.Verbs = append(rows.Live.Verbs,
		catalog.VerbRow{Module: "iam", Resource: "account", Verb: "delete", PerObject: true},
		catalog.VerbRow{Module: "iam", Resource: "user", Verb: "get", PerObject: true},
	)
	b, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	a := domain.Account{ID: "acc-a", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	other := domain.Account{ID: "acc-b", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	u := domain.User{ID: "usr-person", AccountID: a.ID, Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-reader"}
	src := Direct{SourceID: "owner", ObjectType: "account", ObjectID: string(a.ID), Relation: "owner", Recipient: recipient}
	grant := binding(domain.Rule{Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}})
	grant.Recipient, grant.Subjects = recipient, []domain.Subject{recipient}
	owner := grant
	owner.Role = domain.Role{ID: domain.OwnerRoleID, IsSystem: true,
		Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}
	require.True(t, hasObligation(b.Compile(owner), "wildcard_type_producer"))
	for _, tc := range []struct {
		name          string
		exists        bool
		old           []domain.Account
		alreadyMember bool
	}{
		{"new pending", false, nil, false},
		{"existing unscoped", true, []domain.Account{}, false},
		{"existing foreign", true, []domain.Account{other}, false},
		{"existing member", true, []domain.Account{other, a}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image, err := b.PrepareInviteMembership(u, tc.exists, tc.old, a, domain.ClusterSingletonID)
			require.NoError(t, err)
			for _, delta := range []MetadataDelta{image.Direct(src, NewProofBudget()), image.Binding(grant, NewProofBudget()), image.Binding(owner, NewProofBudget())} {
				delta = completeMetadata(t, delta)
				require.NotEmpty(t, delta.After.Effects())
				if tc.alreadyMember {
					require.True(t, EqualEffects(delta.Before, delta.After))
				} else {
					require.Empty(t, delta.Before.Effects())
				}
				for _, effect := range delta.After.Effects() {
					require.Equal(t, "iam_user", effect.Type)
					var exact bool
					for _, c := range effect.Constraints {
						if c.Type == "iam_user" && len(c.Path) == 0 {
							require.Equal(t, []string{string(u.ID)}, c.Region.Objects.IDs)
							exact = true
						}
					}
					require.True(t, exact)
				}
			}
			foreign := src
			foreign.ObjectID = "acc-unseen"
			require.False(t, image.Direct(foreign, NewProofBudget()).After.Complete())
			require.False(t, image.Binding(grant, &ProofBudget{}).After.Complete())
			unsupported := owner
			unsupported.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"*"}, Verbs: []string{"get"}}}
			require.True(t, hasObligation(image.Binding(unsupported, NewProofBudget()).After, "wildcard_type_producer"))
		})
	}
	_, err = b.PrepareInviteMembership(u, true, nil, a, domain.ClusterSingletonID)
	require.Error(t, err)
	_, err = b.PrepareInviteMembership(u, true, []domain.Account{a, a}, a, domain.ClusterSingletonID)
	require.Error(t, err)

	image, err := b.PrepareInviteMembership(u, true, []domain.Account{other}, a, domain.ClusterSingletonID)
	require.NoError(t, err)
	compiled := complete(t, b.CompileDirect(src))
	require.Positive(t, compiled.steps)
	require.NotEmpty(t, compiled.effects)
	require.Len(t, image.before, 1)
	require.Len(t, image.after, 2)

	// One compilation serves three paths. Each path charges one setup step,
	// one step to scan each source effect, then the effect and its constraints
	// again during specialization, including effects that do not match.
	perPath := 1 + len(compiled.effects)
	for _, effect := range compiled.effects {
		perPath += 1 + len(effect.Constraints)
	}
	wantCharge := compiled.steps + 3*perPath
	exact := &ProofBudget{remaining: wantCharge}
	delta := completeMetadata(t, image.Direct(src, exact))
	require.Zero(t, exact.remaining)
	require.Empty(t, delta.Before.Effects())
	require.NotEmpty(t, delta.After.Effects())

	tooTight := &ProofBudget{remaining: wantCharge - 1}
	blocked := image.Direct(src, tooTight)
	require.True(t, blocked.Before.Complete())
	require.False(t, blocked.After.Complete())
	require.True(t, hasObligation(blocked.After, "structural_limit"))
}
