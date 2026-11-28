// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInitialRegistrationFoldedGrantSources(t *testing.T) {
	ctx := t.Context()
	at := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, catalog.Halves{Live: catalog.Rows{
		Modules: []string{"iam", "registry"},
		Resources: []catalog.ResourceRow{
			{Module: "iam", Resource: "project", ObjectType: "project"},
			{Module: "iam", Resource: "account", ObjectType: "account"},
			{Module: "registry", Resource: "registries", ObjectType: "registry_registry", ParentTypes: []string{"project"}, ParentNames: []string{"project"}},
		},
		Verbs: []catalog.VerbRow{{Module: "registry", Resource: "registries", Verb: "get", PerObject: true}},
	}}, granteffect.ProjectorVersion)
	require.NoError(t, err)
	future := at.Add(time.Second)
	for _, tc := range []struct {
		name, state, subject, relation, emittedRelation string
		expiry                                          *time.Time
		fold, emit                                      bool
		want                                            error
	}{
		{name: "held topology and canonical owner"},
		{name: "unattributed projected right", fold: true, subject: "user:recipient", relation: "admin", want: kaname.ErrSourceUnconfirmed},
		{name: "unattributed group right", fold: true, subject: "group:recipient#member", relation: "admin", want: kaname.ErrSourceUnconfirmed},
		{name: "orphan live ledger before fold", emit: true, state: "ACTIVE", subject: "user:recipient", relation: "admin", emittedRelation: "viewer", want: kaname.ErrSourceUnconfirmed},
		{name: "active emitted folded right", fold: true, emit: true, state: "ACTIVE", subject: "user:recipient", relation: "admin", expiry: &future},
		{name: "expired folded right", fold: true, emit: true, state: "ACTIVE", subject: "user:recipient", relation: "admin", expiry: &at, want: kaname.ErrSourceUnconfirmed},
		{name: "pending cannot explain a serving fold", fold: true, emit: true, state: "PENDING", subject: "user:recipient", relation: "admin", want: kaname.ErrSourceUnconfirmed},
		{name: "withdrawn ledger without serving fold", emit: true, state: "REVOKED", subject: "user:recipient", relation: "admin"},
		{name: "withdrawn ledger with serving fold", fold: true, emit: true, state: "REVOKED", subject: "user:recipient", relation: "admin", want: kaname.ErrSourceUnconfirmed},
		{name: "live candidate without emission cannot explain fold", fold: true, state: "ACTIVE", subject: "user:recipient", relation: "admin", want: kaname.ErrSourceUnconfirmed},
		{name: "unrelated account installation right", fold: true, subject: "service_account:module", relation: "fga_writer"},
		{name: "publication shape with no admissible ancestor source", fold: true, subject: domain.PublicationSubject, relation: domain.PublicationRelation, want: kaname.ErrSourceUnconfirmed},
		{name: "untyped creator", fold: true, subject: "creator:recipient", relation: "owner_guess", want: kaname.ErrSourceUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := initialRegistrationCaptureFixture(t)
			addRow := func(k resourceSourceKey, value any) {
				prev := p.parents.source.entries[k]
				parentCaptureRows(t, p.parents, k, value)
				p.parents.source.entries[k] = append(prev, p.parents.source.entries[k]...)
			}
			account := p.row.ParentAccountID
			if tc.fold {
				addRow(resourceSourceKey{kind: resourceSourcePointerFacts, typ: "account", id: account},
					map[string]any{"object_type": "account", "object_id": account, "relation": tc.relation,
						"subject": tc.subject, "condition_name": "", "condition_params": map[string]string{}})
			}
			if tc.state != "" {
				id := "acb-provenance------"
				b := map[string]any{"id": id, "role_id": nil, "is_system": true, "granted_relation": "admin", "status": tc.state,
					"subject_type": "user", "subject_id": "recipient", "resource_type": "account", "resource_id": account,
					"scope": int(domain.ScopeAccount), "expires_at": tc.expiry, "target": map[string]bool{"allInScope": true}}
				if tc.state == "REVOKED" {
					b["revoked_at"] = at
				}
				if tc.emittedRelation != "" {
					b["granted_relation"] = tc.emittedRelation
				}
				addRow(resourceSourceKey{kind: resourceSourceRegistrationScopeRelations, typ: "account", id: account}, b)
				addRow(resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: id}, b)
				addRow(resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: id},
					map[string]any{"binding_id": id, "subject_type": "user", "subject_id": "recipient", "ordinal": 0,
						"resource_type": "account", "resource_id": account})
				if tc.emit {
					addRow(resourceSourceKey{kind: resourceSourceFactLedgerHolders, typ: "account", id: account},
						map[string]any{"binding_id": id, "source": "binding", "fga_user": tc.subject, "relation": tc.relation, "object": "account:" + account})
				}
			}
			c, err := p.captureInitialRegistrationLabels(ctx)
			require.NoError(t, err)
			c.image.Root.Type, c.image.New.ObjectType = "registry.registries", "registry.registries"
			for _, ancestor := range c.image.Ancestors {
				ancestor.Path[0].From = "registry_registry"
			}
			c.source.lifetime.bundle = bundle
			work := granteffect.NewProofBudget()
			effects, err := c.compileGrantEffects(ctx, work)
			require.NoError(t, err)
			n, _, _ := effects.accountOwner.Cost()
			require.Positive(t, n, "the admitted account owner reaches this exact NEW")
			require.NoError(t, c.source.seal())
			writer := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: p.parents.tx}}, fence: authorityFence{decisionAt: at}}
			require.NoError(t, c.source.lifetime.prepare(writer))
			require.NoError(t, c.source.lifetime.bind(writer))
			d := initialRegistrationDecision{capture: c, effects: effects}
			require.ErrorIs(t, d.checkFoldedGrantSources(ctx, at.Add(time.Microsecond), work), kaname.ErrSourceUnconfirmed)
			require.ErrorIs(t, d.checkFoldedGrantSources(ctx, at, work), tc.want)
			exhausted := granteffect.NewProofBudget()
			require.True(t, exhausted.Charge(granteffect.MaxSteps))
			require.ErrorIs(t, d.checkFoldedGrantSources(ctx, at, exhausted), kaname.ErrSourceReadLimit)
		})
	}
}
