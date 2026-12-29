// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func TestDeriveMatchesMarshalPerEffect(t *testing.T) {
	c := derivationCompiler(t)
	account := exact("account", "acc-synthetic")
	plain := Set{identity: c.identity}
	p := Provenance{
		SourceID: "acb-synthetic-<>&\\\"\n\u2028\u2029\xff",
		RoleID:   domain.OwnerRoleID, AuthoredRuleFP: "authored", ProjectedRuleFP: "projected",
		Primitive: "scope_self", ModelOrigin: "overwritten on effects only",
	}

	unlimited := deriveMarshalPerEffect(c, plain, "account", "admin", account, Condition{}, p)
	require.Greater(t, len(unlimited.effects), 1)
	firstRaw, err := json.Marshal(unlimited.effects[0])
	require.NoError(t, err)
	lastSlot := make([]Effect, MaxEffects-1)
	scoped := domain.ScopeAnchor{Type: "project", ID: "prj-synthetic"}
	regions := []Constraint{
		{Type: "project", Path: []authzmodel.EffectHop{}, Within: &scoped, Region: grantcoverage.Region{
			Objects:      grantcoverage.Objects{Kind: grantcoverage.ObjectIDs, IDs: []string{"id-ю", "quoted\"\n"}},
			Labels:       map[string]string{"β<": "\t&", "\xff": "\\"},
			AccessLabels: map[string]string{"protected": "a\u2029"},
			Creator:      grantcoverage.Creator{Kind: grantcoverage.ExactCreator, Subject: domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sa-synthetic"}},
		}},
		{Type: "account", Path: []authzmodel.EffectHop{{From: "project", Pointer: "a<\t", To: "account"}}, Region: grantcoverage.Region{
			Objects:      grantcoverage.Objects{Kind: grantcoverage.AllObjects, IDs: []string{}},
			Labels:       map[string]string{},
			AccessLabels: map[string]string{},
		}},
	}
	for _, tc := range []struct {
		name      string
		typ, rel  string
		region    []Constraint
		condition Condition
		start     Set
	}{
		{name: "owner admin", typ: "account", rel: "admin", region: account, start: plain},
		{name: "zero constraints", typ: "account", rel: "admin", region: []Constraint{}, start: plain},
		{name: "nested constraints and escaping", typ: "account", rel: "admin", region: regions,
			condition: Condition{Name: "fresh", Parameters: `{"at":"2026-01-01T00:00:00Z","example":"<>&"}`}, start: plain},
		{name: "project get", typ: "project", rel: "v_get", region: exact("project", "prj-synthetic"), start: plain},
		{name: "no matching relation", typ: "account", rel: "missing", region: account, start: plain},
		{name: "exact byte budget", typ: "account", rel: "admin", region: account,
			start: Set{identity: c.identity, outputBytes: MaxInputBytes - unlimited.outputBytes}},
		{name: "one byte short", typ: "account", rel: "admin", region: account,
			start: Set{identity: c.identity, outputBytes: MaxInputBytes - unlimited.outputBytes + 1}},
		{name: "effect count limit", typ: "account", rel: "admin", region: account,
			start: Set{identity: c.identity, effects: lastSlot}},
		{name: "byte limit precedes effect count", typ: "account", rel: "admin", region: account,
			start: Set{identity: c.identity, effects: make([]Effect, MaxEffects), outputBytes: MaxInputBytes - len(firstRaw) + 1}},
		{name: "work still counts after output limit", typ: "account", rel: "admin", region: account,
			start: Set{identity: c.identity, steps: MaxSteps - 1, outputBytes: MaxInputBytes}},
		{name: "already limited", typ: "account", rel: "admin", region: account,
			start: Set{identity: c.identity, limited: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := deriveMarshalPerEffect(c, tc.start, tc.typ, tc.rel, tc.region, tc.condition, p)
			got := tc.start
			c.derive(&got, tc.typ, tc.rel, tc.region, tc.condition, p)
			require.Equal(t, want.steps, got.steps)
			require.Equal(t, want.outputBytes, got.outputBytes)
			require.Equal(t, want.limited, got.limited)
			require.Equal(t, want.obligations, got.obligations)
			require.Equal(t, want.identity, got.identity)
			require.True(t, reflect.DeepEqual(want.effects, got.effects), "effect values, order or multiplicity differ")
		})
	}
}

// deriveMarshalPerEffect is a reference that serializes each complete effect
// before charging it to the set.
func deriveMarshalPerEffect(c *Compiler, s Set, typ, rel string, region []Constraint, condition Condition, p Provenance) Set {
	if s.limited {
		return s
	}
	matches := c.derivationIndex[derivationSource{typ, rel}]
	if len(matches) == 0 {
		s.obligations = append(s.obligations, Obligation{"emitted_relation", typ + "." + rel, p})
	}
	add := func(e Effect) {
		if s.limited {
			return
		}
		raw, _ := json.Marshal(e)
		if len(raw) > MaxInputBytes-s.outputBytes {
			s.limited = true
			s.obligations = append(s.obligations, Obligation{Code: "structural_limit", Detail: "effect bytes"})
			return
		}
		s.outputBytes += len(raw)
		if len(s.effects) >= MaxEffects {
			s.limited = true
			if len(s.obligations) == 0 || s.obligations[len(s.obligations)-1].Code != "structural_limit" {
				s.obligations = append(s.obligations, Obligation{Code: "structural_limit", Detail: "effect output"})
			}
			return
		}
		e.Constraints = cloneConstraints(e.Constraints)
		s.effects = append(s.effects, e)
	}
	for _, i := range matches {
		s.steps++
		if s.steps > MaxSteps {
			s.limited = true
			s.obligations = append(s.obligations, Obligation{"work_limit", "reverse derivation", p})
			break
		}
		d := c.derivations[i]
		constraints := cloneConstraints(region)
		for i := range constraints {
			constraints[i].Path = append(append([]authzmodel.EffectHop(nil), d.Path...), constraints[i].Path...)
		}
		ep := p
		ep.ModelOrigin = d.Origin
		a := grantcoverage.Action{Kind: grantcoverage.Relation, Name: d.Relation}
		if strings.HasPrefix(d.Relation, "v_") {
			a = grantcoverage.Action{Kind: grantcoverage.Verb, Name: strings.TrimPrefix(d.Relation, "v_")}
		}
		add(Effect{Kind: Use, Type: d.ObjectType, Action: a, Constraints: constraints, Condition: condition, Provenance: ep})
		if domain.IsScopeAnchorKind(d.ObjectType) && d.Relation == "admin" {
			add(Effect{Kind: ScopeAdmin, Type: d.ObjectType, Constraints: constraints, Condition: condition, Provenance: ep})
		}
	}
	return s
}

func TestDeriveOwnsConstraintCopies(t *testing.T) {
	c := derivationCompiler(t)
	account := domain.ScopeAnchor{Type: "account", ID: "acc-synthetic"}
	input := exact("account", account.ID)
	input[0].Path = []authzmodel.EffectHop{{From: "project", Pointer: "account", To: "account"}}
	input[0].Region.Labels = map[string]string{"team": "blue"}
	input[0].Region.AccessLabels = map[string]string{"tier": "internal"}
	input[0].Within = &account

	want := deriveMarshalPerEffect(c, Set{}, "account", "admin", input, Condition{}, Provenance{})
	var got Set
	c.derive(&got, "account", "admin", input, Condition{}, Provenance{})
	require.Greater(t, len(got.effects), 1)

	constraint := &got.effects[0].Constraints[0]
	constraint.Path[0].Pointer = "changed"
	constraint.Region.Objects.IDs[0] = "changed"
	constraint.Region.Labels["team"] = "changed"
	constraint.Region.AccessLabels["tier"] = "changed"
	constraint.Within.ID = "changed"

	require.Equal(t, "account", input[0].Path[0].Pointer)
	require.Equal(t, []string{"acc-synthetic"}, input[0].Region.Objects.IDs)
	require.Equal(t, "blue", input[0].Region.Labels["team"])
	require.Equal(t, "internal", input[0].Region.AccessLabels["tier"])
	require.Equal(t, "acc-synthetic", account.ID)
	require.Equal(t, want.effects[1:], got.effects[1:])
}

func derivationCompiler(tb testing.TB) *Compiler {
	tb.Helper()
	c, err := New(authzmodel.DSL, accountCreationRows())
	require.NoError(tb, err)
	return c
}

func BenchmarkDeriveAccountOwnerAdmin(b *testing.B) {
	c := derivationCompiler(b)
	scope := exact("account", "acc-synthetic")
	p := Provenance{
		SourceID: "acb-synthetic-owner", RoleID: domain.OwnerRoleID, Primitive: "scope_self",
		AuthoredRuleFP: strings.Repeat("a", 64), ProjectedRuleFP: "scope_self",
	}
	var sample Set
	c.derive(&sample, "account", "admin", scope, Condition{}, p)
	require.NotEmpty(b, sample.effects)
	b.ReportAllocs()
	for b.Loop() {
		var s Set
		c.derive(&s, "account", "admin", scope, Condition{}, p)
	}
}

func BenchmarkCompileAccountOwnerProjectGet(b *testing.B) {
	c := derivationCompiler(b)
	owner := binding(domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}})
	owner.SourceID = "acb-synthetic-owner"
	owner.Scope.ID = "acc-synthetic"
	owner.Recipient.ID = "usr-synthetic-owner"
	owner.Subjects = []domain.Subject{owner.Recipient}
	owner.Role.ID = domain.OwnerRoleID
	owner.Role.IsSystem = true
	owner.Role.ClusterID = domain.ClusterSingletonID
	owner.Role.Lifecycle.State = domain.RoleLifecycleDeclared
	owner.CapabilityVersion = 0
	var err error
	owner.Role.Permissions, err = domain.CompileRules(owner.Role.Rules)
	require.NoError(b, err)
	require.True(b, isCanonicalAccountScopeSelfRole(owner.Role, domain.OwnerRoleID))

	projectGet := binding(domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}})
	projectGet.Scope = domain.ScopeAnchor{Type: "project", ID: "prj-synthetic"}
	projectGet.Recipient.ID = "usr-synthetic-reader"
	projectGet.Subjects = []domain.Subject{projectGet.Recipient}
	for _, compiled := range []Set{c.compileAccountScopeSelf(owner), c.Compile(projectGet)} {
		require.True(b, compiled.Complete(), "%+v", compiled.Obligations())
		require.NotEmpty(b, compiled.effects)
	}
	b.ReportAllocs()
	for b.Loop() {
		c.compileAccountScopeSelf(owner)
		c.Compile(projectGet)
	}
}

func BenchmarkNewGrantEffectCompiler(b *testing.B) {
	rows := accountCreationRows()
	b.ReportAllocs()
	for b.Loop() {
		_, err := New(authzmodel.DSL, rows)
		if err != nil {
			b.Fatal(err)
		}
	}
}
