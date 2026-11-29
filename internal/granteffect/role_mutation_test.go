// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	"github.com/stretchr/testify/require"
)

func TestRoleMutationUsesBothHeldImagesForSelfCarrier(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "role", ObjectType: "iam_role", ParentTypes: []string{"account"}, ParentNames: []string{"account"}})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "role", Verb: "list", PerObject: true})
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	base := domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}
	old := domain.Role{ID: "rol-focus", AccountID: "acc-a", Labels: domain.Labels{"env": "green"}, AccessLabels: domain.Labels{"env": "blue"}}
	previous := base
	previous.MatchLabels = map[string]string{"env": "red"}
	old.Rules = domain.Rules{previous}
	b := binding(previous)
	b.Role = old
	b.Subjects = []domain.Subject{b.Recipient}

	// Neither the new rules on OLD nor the old rules on NEW select this
	// object. Together the rules replacement and relabeling introduce list.
	next := old
	next.Labels = domain.Labels{"env": "blue"}
	proposed := base
	proposed.MatchLabels = map[string]string{"env": "blue"}
	next.Rules = domain.Rules{proposed}
	image, err := bundle.PrepareRoleSelectorMutation(&old, next)
	require.NoError(t, err)
	pair := completeMetadata(t, image.Binding(b, next, 1))
	require.Empty(t, pair.Before.Effects())
	require.NotEmpty(t, pair.After.Effects())
	proves(t, pair.Before, pair.After, false)

	// The independently held protected map still selects on both sides,
	// even though the ordinary map gains the same key/value.
	protected := base
	protected.MatchAccessLabels = map[string]string{"env": "blue"}
	foreign := b
	foreign.Role.ID, foreign.Role.Rules = "rol-other", domain.Rules{protected}
	pair = completeMetadata(t, image.Binding(foreign, foreign.Role, 1))
	require.NotEmpty(t, pair.Before.Effects())
	proves(t, pair.Before, pair.After, true)

	created := next
	created.AccessLabels = nil
	creation, err := bundle.PrepareRoleSelectorMutation(nil, created)
	require.NoError(t, err)
	foreign.Role.Rules = domain.Rules{base}
	pair = completeMetadata(t, creation.Binding(foreign, foreign.Role, 1))
	require.Empty(t, pair.Before.Effects())
	require.NotEmpty(t, pair.After.Effects())
	created.AccountID = "acc-other"
	_, err = bundle.PrepareRoleSelectorMutation(&old, created)
	require.Error(t, err)
}

func TestRoleObjectProtectedSelectorUsesOnlyItsOwnMap(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "role", ObjectType: "iam_role"})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "role", Verb: "list", PerObject: true})
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	old := domain.Role{ID: "rol-focus", AccountID: "acc-a", Labels: domain.Labels{"env": "blue"}, AccessLabels: domain.Labels{"env": "green"}}
	next := old
	next.AccessLabels = domain.Labels{"env": "blue"}
	rule := domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}
	protected := rule
	protected.MatchAccessLabels = map[string]string{"env": "blue"}
	ordinary := rule
	ordinary.MatchLabels = map[string]string{"env": "blue"}
	for _, example := range []struct {
		name      string
		rule      domain.Rule
		before    *domain.Role
		after     domain.Role
		old, new  bool
		selection bool
	}{
		{"create", protected, nil, next, false, true, true},
		{"replace", protected, &old, next, false, true, true},
		{"clear", protected, &next, domain.Role{ID: next.ID, AccountID: next.AccountID, Labels: next.Labels}, true, false, true},
		{"ordinary", ordinary, &old, next, true, true, false},
	} {
		t.Run(example.name, func(t *testing.T) {
			b := binding(example.rule)
			b.Subjects = []domain.Subject{b.Recipient}
			image, err := bundle.PrepareRoleSelectorMutation(example.before, example.after)
			require.NoError(t, err)
			require.Equal(t, example.selection, image.LabelsMayChange(b.Role))
			delta := completeMetadata(t, image.Binding(b, b.Role, b.CapabilityVersion))
			require.Equal(t, example.old, len(delta.Before.Effects()) != 0)
			require.Equal(t, example.new, len(delta.After.Effects()) != 0)
		})
	}
}

func TestRoleMutationSelectorSpecializesCanonicalWildcard(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "role", ObjectType: "iam_role"})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "role", Verb: "list", PerObject: true})
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	old := domain.Role{ID: "rol-focus", AccountID: "acc-a"}
	next := old
	next.Labels = domain.Labels{"env": "green"}
	update, err := bundle.PrepareRoleSelectorMutation(&old, next)
	require.NoError(t, err)
	create, err := bundle.PrepareRoleSelectorMutation(nil, next)
	require.NoError(t, err)

	// The platform viewer names get across all types. iam.role only exposes
	// list in this snapshot, and its complete focal effect remains provable.
	wildcard := domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"list", "get"}}
	b := binding(wildcard)
	b.Role.IsSystem = true
	b.Subjects = []domain.Subject{b.Recipient}
	require.False(t, bundle.Compile(b).Complete())
	require.False(t, update.LabelsMayChange(b.Role))
	delta := completeMetadata(t, update.Binding(b, b.Role, b.CapabilityVersion))
	require.NotEmpty(t, delta.Before.Effects())
	proves(t, delta.Before, delta.After, true)
	delta = completeMetadata(t, create.Binding(b, b.Role, b.CapabilityVersion))
	require.Empty(t, delta.Before.Effects())
	require.NotEmpty(t, delta.After.Effects())
	for _, effect := range delta.After.Effects() {
		require.Equal(t, "iam_role", effect.Type)
		for _, constraint := range effect.Constraints {
			require.Equal(t, []string{string(next.ID)}, constraint.Region.Objects.IDs)
		}
	}

	// Suppression is the known cluster materializer behavior. A scoped form
	// outside the validated platform shape keeps the wildcard obligation.
	clusterBinding := b
	clusterBinding.Scope = domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	suppressed := completeMetadata(t, create.Binding(clusterBinding, clusterBinding.Role, clusterBinding.CapabilityVersion))
	require.Empty(t, suppressed.After.Effects())
	b.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"*"}, Verbs: []string{"list"}}}
	require.False(t, create.Binding(b, b.Role, b.CapabilityVersion).After.Complete())
}

func TestRoleMutationProofBudgetIgnoresUnrelatedDerivations(t *testing.T) {
	raw, err := publicreadfixture.Read("registry.delegation-fixture.yaml")
	require.NoError(t, err)
	raw, err = publicreadfixture.WithWrites(raw)
	require.NoError(t, err)
	module, err := manifest.Load(raw)
	require.NoError(t, err)
	model, report, err := modelcompose.Compose(authzmodel.DSL, []*manifest.Manifest{module})
	require.NoError(t, err)
	halves := catalog.Halves{Live: catalog.Rows{
		Modules:   []string{"iam"},
		Resources: []catalog.ResourceRow{{Module: "iam", Resource: "role", ObjectType: "iam_role"}},
		Verbs: []catalog.VerbRow{
			{Module: "iam", Resource: "role", Verb: "list", PerObject: true},
			{Module: "iam", Resource: "role", Verb: "update", PerObject: true},
		},
	}}
	bundle, err := NewBundle(t.Context(), model, halves, ProjectorVersion, report.KeyTerms...)
	require.NoError(t, err)
	before := domain.Role{ID: "rol-focal", AccountID: "acc-a", Rules: domain.Rules{
		{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}},
	}}
	after := before
	after.Rules = domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list", "update"}}}
	image, err := bundle.PrepareRoleSelectorMutation(&before, after)
	require.NoError(t, err)

	// The account fence boundary test has up to 256 holders. Each holder is
	// evaluated for both the whole grant and its effect on the edited role.
	const carriers = 256
	work := NewProofBudget()
	for _, recipient := range []domain.Subject{
		{Type: domain.SubjectTypeServiceAccount, ID: "sva-recipient"},
		{Type: domain.SubjectTypeGroup, ID: "grp-recipient"},
	} {
		oldBinding := Binding{SourceID: "acb-held", Role: before,
			Scope: domain.ScopeAnchor{Type: "account", ID: "acc-a"}, Target: domain.AccessTarget{AllInScope: true},
			Recipient: recipient, Subjects: []domain.Subject{recipient}}
		nextBinding := oldBinding
		nextBinding.Role, nextBinding.CapabilityVersion = after, 1
		focal := image.Binding(oldBinding, after, nextBinding.CapabilityVersion)
		// One bookkeeping step each for the full and focal OLD/NEW pairs.
		carrierSteps := 2
		for _, effects := range []Set{bundle.Compile(oldBinding), bundle.Compile(nextBinding), focal.Before, focal.After} {
			require.True(t, effects.Complete(), "%v", effects.Obligations())
			require.NotEmpty(t, effects.Effects())
			_, _, steps := effects.Cost()
			carrierSteps += steps
		}
		t.Logf("%s compilation cost per carrier: %d steps", recipient.Type, carrierSteps)
		require.True(t, work.Charge(carrierSteps*carriers/2), "compilation exceeds the shared mutation budget")
	}
}
