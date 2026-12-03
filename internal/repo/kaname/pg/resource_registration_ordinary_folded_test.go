// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRegistrationNewRootRequiresHeldAncestorMember(t *testing.T) {
	rows := catalog.Rows{
		Modules: []string{"iam", "registry"},
		Resources: []catalog.ResourceRow{
			{Module: "iam", Resource: "account", ObjectType: "account"},
			{Module: "iam", Resource: "project", ObjectType: "project", ParentTypes: []string{"account"}, ParentNames: []string{"account"}},
			{Module: "registry", Resource: "registries", ObjectType: "registry_registry", ParentTypes: []string{"project"}, ParentNames: []string{"project"}},
		},
		Verbs: []catalog.VerbRow{{Module: "registry", Resource: "registries", Verb: "get", PerObject: true}},
	}
	for _, verb := range []string{"get", "list", "update", "delete"} {
		rows.Verbs = append(rows.Verbs, catalog.VerbRow{Module: "iam", Resource: "account", Verb: verb, PerObject: true})
	}
	bundle, err := granteffect.NewBundle(t.Context(), authzmodel.DSL, catalog.Halves{Live: rows}, granteffect.ProjectorVersion)
	require.NoError(t, err)
	root := domain.ResourceRef{Type: "registry.registries", ID: "reg-new"}
	rootKey := domain.ScopeAnchor{Type: "registry_registry", ID: root.ID}
	account := domain.ScopeAnchor{Type: "account", ID: "acc-a---------------"}
	accountObject := domain.MirrorObject{ObjectType: "iam.account", ObjectID: account.ID, ParentAccountIDs: []string{account.ID}}
	member := domain.ResourceRef{Type: accountObject.ObjectType, ID: accountObject.ObjectID}
	project := domain.MirrorObject{ObjectType: "iam.project", ObjectID: "prj-a---------------", ParentAccountIDs: []string{account.ID}}
	toProject := authzmodel.EffectHop{From: rootKey.Type, Pointer: "project", To: "project"}
	toAccount := authzmodel.EffectHop{From: "project", Pointer: "account", To: account.Type}
	newRoot := granteffect.ResourceRegistrationImage{
		Object: domain.MirrorObject{ObjectType: root.Type, ObjectID: root.ID, ParentProjectID: project.ObjectID, ParentAccountIDs: []string{account.ID}},
		Ancestors: []granteffect.RegistrationAncestor{
			{Path: []authzmodel.EffectHop{toProject}, Object: project},
			{Path: []authzmodel.EffectHop{toProject, toAccount}, Object: accountObject},
		},
	}
	change, err := bundle.PrepareResourceRegistrationChange(root, nil, newRoot)
	require.NoError(t, err)

	at := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	recipient := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "svc-fixture"}
	rules := domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"}}}
	role := domain.Role{ID: "rol-scoped----------", Rules: rules, Lifecycle: domain.RoleLifecycle{State: domain.RoleLifecycleDeclared}}
	binding := domain.AccessBinding{
		ID: "acb-scoped----------", RoleID: role.ID, Subjects: []domain.Subject{recipient},
		Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: account.ID,
		Target: domain.AccessTarget{AllInScope: true}, Status: domain.AccessBindingStatusActive,
	}
	carrier := granteffect.Binding{
		SourceID: string(binding.ID), Role: role, Scope: account, Target: binding.Target,
		Recipient: recipient, Subjects: binding.Subjects, CapabilityVersion: 1,
	}
	subject := domain.FGASubjectRef(string(recipient.Type), string(recipient.ID))
	tuple := domain.MembershipTuple{Object: account.Type + ":" + account.ID, Relation: "admin", User: subject}
	emptyCondition := ""
	fact := registrationProgramFact{
		registrationProgramCoordinate: registrationProgramCoordinate{Type: account.Type, ID: account.ID},
		Relation:                      tuple.Relation, Subject: tuple.User, Condition: &emptyCondition, Params: map[string]json.RawMessage{},
	}
	factKey := resourceSourceKey{kind: resourceSourcePointerFacts, typ: account.Type, id: account.ID}
	memberKey := resourceSourceKey{kind: resourceSourceObjectMembers, typ: member.Type, id: member.ID}
	pointer := service.RelationTuple{Object: rootKey.Type + ":" + rootKey.ID, Relation: "project", User: "project:" + project.ObjectID}
	newFold, err := json.Marshal(registrationProgramFact{
		registrationProgramCoordinate: registrationProgramCoordinate{Type: rootKey.Type, ID: rootKey.ID},
		Relation:                      pointer.Relation, Subject: pointer.User, Condition: &emptyCondition, Params: map[string]json.RawMessage{},
	})
	require.NoError(t, err)
	required := true
	program := registrationSemanticProgram{FoldImages: []registrationProgramImage{
		{Table: "relation_fact", Operation: "INSERT", Required: &required, Old: json.RawMessage("null"), New: newFold},
	}}

	for _, tc := range []struct {
		name string
		edit func(*testing.T, *ordinaryRegistrationRecipients)
	}{
		{name: "standing member with no old root"},
		{name: "missing ledger holder", edit: func(_ *testing.T, r *ordinaryRegistrationRecipients) {
			r.ledgerHolders = nil
		}},
		{name: "wrong ledger tuple", edit: func(_ *testing.T, r *ordinaryRegistrationRecipients) {
			r.ledgerHolders[0].tuple.User = "service_account:svc-other"
		}},
		{name: "scope-only ledger holder", edit: func(_ *testing.T, r *ordinaryRegistrationRecipients) {
			r.ledgerHolders[0].member = domain.ResourceRef{}
		}},
		{name: "missing active member", edit: func(_ *testing.T, r *ordinaryRegistrationRecipients) {
			r.source.entries[memberKey] = nil
		}},
		{name: "expired holder at the final clock", edit: func(_ *testing.T, r *ordinaryRegistrationRecipients) {
			r.ledgerHolders[0].binding.ExpiresAt = &at
		}},
		{name: "missing raw folded source", edit: func(_ *testing.T, r *ordinaryRegistrationRecipients) {
			delete(r.source.entries, factKey)
		}},
		{name: "wrong raw folded subject", edit: func(t *testing.T, r *ordinaryRegistrationRecipients) {
			other := fact
			other.Subject = "service_account:svc-other"
			parentCaptureRows(t, &resourceParentCapture{source: r.source}, factKey, other)
		}},
		{name: "conditional raw fact cannot explain an unconditional tuple", edit: func(t *testing.T, r *ordinaryRegistrationRecipients) {
			condition := "expires_at"
			other := fact
			other.Condition = &condition
			parentCaptureRows(t, &resourceParentCapture{source: r.source}, factKey, other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := &resourceSourceCapture{
				sealed: true, lifetime: &resourceAttemptLifetime{bundle: bundle}, entries: make(map[resourceSourceKey][]resourceSourceRow),
			}
			parents := &resourceParentCapture{source: source}
			parentCaptureRows(t, parents, factKey, fact)
			parentCaptureRows(t, parents, memberKey, map[string]any{
				"binding_id": binding.ID, "role_id": role.ID, "rule_fp": "scope_self", "object_type": member.Type,
				"object_id": member.ID, "verification_status": domain.VerificationActive,
			})
			topology := &ordinaryRegistrationTopology{
				root: root, coordinate: rootKey, source: source,
				nodes: map[domain.ScopeAnchor]*ordinaryRegistrationTopologyNode{
					account: {object: accountObject},
					rootKey: {policy: domain.WritePolicy{ObjectType: rootKey.Type, Pointers: []domain.ParentPointer{{Name: "project", Type: "project"}}}},
				},
			}
			recipients := &ordinaryRegistrationRecipients{
				initialRegistrationCapture: &initialRegistrationCapture{
					initialRegistrationBindingCensus: &initialRegistrationBindingCensus{source: source,
						bindings: []initialRegistrationBinding{{binding: carrier, authoredRules: rules}}},
					ancestors:     []initialRegistrationAncestorSources{{coordinate: account, facts: source.entries[factKey]}},
					ledgerHolders: []initialRegistrationLedgerHolder{{tuple: tuple, member: member, binding: binding, role: role, recipient: recipient}},
				},
				topology:    topology,
				objects:     map[domain.ResourceRef]domain.MirrorObject{member: accountObject},
				members:     map[domain.ResourceRef][]domain.MirrorObject{member: nil},
				projections: map[domain.RoleID]bool{role.ID: true},
			}
			c := &ordinaryRegistrationEffectCensus{
				recipients: recipients, change: change, before: topology.imageCoordinates(nil), after: topology.imageCoordinates(&newRoot),
				explained: make(map[registrationFoldSource]bool), roles: make(map[registrationCarrierKey]ordinaryRegistrationRoleEffect),
				work: granteffect.NewProofBudget(), at: at,
			}
			require.NoError(t, c.compileBindingEffects(t.Context()))
			require.NoError(t, c.captureFoldedEffects(t.Context(), pointer, program))
			key := registrationFoldSource{MembershipTuple: tuple}
			require.True(t, c.foldedAfter[key])
			direct, err := ordinaryRegistrationFoldDirect(key)
			require.NoError(t, err)
			delta := change.Direct(direct, false, true)
			require.True(t, delta.Before.Complete() && delta.After.Complete())
			require.Empty(t, delta.Before.Effects())
			require.NotEmpty(t, delta.After.Effects())

			if tc.edit == nil {
				require.NoError(t, c.confirmFoldedSources(t.Context()))
			} else {
				tc.edit(t, recipients)
				require.ErrorIs(t, c.confirmFoldedSources(t.Context()), kaname.ErrSourceUnconfirmed)
			}
			require.Empty(t, c.foldedBefore, "the old root had no effect from the ancestor fact")
		})
	}
}
