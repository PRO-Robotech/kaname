// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInitialRegistrationGrantUsesOneDecisionAndCoversLiveRecipients(t *testing.T) {
	ctx := t.Context()
	bundle := metadataPolicyBundle(t)
	at := time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC)
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_issuer"}
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	project := domain.ScopeAnchor{Type: "project", ID: "prj_target"}
	binding := metadataPolicyBinding("first", recipient, nil)
	want := bundle.Compile(binding)
	require.True(t, want.Complete())
	require.NotEmpty(t, want.Effects())
	needsGrant := errors.New("requires issuer census")
	w := metadataPolicyWriter{bundle: bundle, at: at, admit: needsGrant}
	change := InitialRegistrationGrant{Recipient: recipient, Binding: &binding, Authored: want, ExpiresAt: &at}

	require.NoError(t, RequireInitialRegistrationGrant(ctx, w, actor, project, granteffect.NewProofBudget(), []InitialRegistrationGrant{change}))
	later := at.Add(time.Microsecond)
	live := change
	live.ExpiresAt = &later
	require.ErrorIs(t, RequireInitialRegistrationGrant(ctx, w, actor, project, granteffect.NewProofBudget(), []InitialRegistrationGrant{change, live}), needsGrant)
	live.Recipient = domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_other"}
	require.ErrorIs(t, RequireInitialRegistrationGrant(ctx, w, actor, project, granteffect.NewProofBudget(), []InitialRegistrationGrant{live}), iamerr.ErrUnavailable)
	exhausted := granteffect.NewProofBudget()
	require.True(t, exhausted.Charge(granteffect.MaxSteps))
	require.ErrorIs(t, RequireInitialRegistrationGrant(ctx, w, actor, project, exhausted, []InitialRegistrationGrant{change}), kaname.ErrSourceReadLimit)
}

func TestInitialRegistrationNamedRoleCannotCoverAdditionalMaterializedEffect(t *testing.T) {
	ctx := t.Context()
	bundle := metadataPolicyBundle(t)
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_issuer"}
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_target"}
	authored := metadataPolicyBinding("wanted", recipient, nil)
	previous := metadataPolicyBinding("wanted", recipient, nil)
	previous.Role.Rules[0].Verbs = []string{"update"}
	authoredEffects, projectedEffects := bundle.Compile(authored), bundle.Compile(previous)
	for _, set := range []granteffect.Set{authoredEffects, projectedEffects} {
		require.True(t, set.Complete(), "%+v", set.Obligations())
		require.NotEmpty(t, set.Effects())
	}
	create := metadataPolicyBinding("issuer-create", actor, nil)
	create.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"create"}}}
	bind := metadataPolicyBinding("issuer-bind", actor, nil)
	bind.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"bind"}, ResourceNames: []string{string(authored.Role.ID)}}}
	createRef, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityCreateBinding, Anchor: authored.Scope})
	require.NoError(t, err)
	bindRef, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: authored.Scope, RoleID: authored.Role.ID})
	require.NoError(t, err)
	w := metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(), allow: map[string]bool{
		createRef.Relation + " " + createRef.Object(): true,
		bindRef.Relation + " " + bindRef.Object():     true,
	}}
	p := WitnessedLowerBound{bundle: bundle, at: w.at, effects: granteffect.Union(bundle.Compile(create), bundle.Compile(bind))}
	p.census.Actor, p.census.Identity = actor, bundle.Identity()
	check := func(change InitialRegistrationGrant) error {
		proof := &initialRegistrationProof{WitnessedLowerBound: p,
			standing: make(map[registrationGrantCoordinate]bool), apply: make(map[registrationLabelCoordinate]bool)}
		return requireInitialRegistrationCarrier(ctx, w, proof, granteffect.NewProofBudget(), authored.Scope, authored.Role.ID, change)
	}

	change := InitialRegistrationGrant{Recipient: recipient, Binding: &authored, Authored: authoredEffects, Materialized: &authoredEffects}
	require.NoError(t, check(change))
	change.Materialized = &projectedEffects
	require.ErrorIs(t, check(change), iamerr.ErrPermissionDenied)

	issuerUse := metadataPolicyBinding("issuer-update", actor, nil)
	issuerUse.Role.Rules[0].Verbs = []string{"update"}
	p.effects = granteffect.Union(p.effects, bundle.Compile(issuerUse))
	require.NoError(t, check(change))
}
