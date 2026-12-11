// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

func TestScopedRegistrationRequiresVirginSignedInsertion(t *testing.T) {
	point := &registrationInitialPoint{
		account: "acc123", project: "prj123", dotted: "iori.environment", modelType: "iori_environment", objectID: "ien123",
		sourceVersion: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
	}
	tuple := service.RelationTuple{User: "iori_application:iap123", Relation: "parent", Object: "iori_environment:ien123"}
	coordinate := registrationProgramCoordinate{Type: point.modelType, ID: point.objectID}
	for _, tc := range []struct {
		name   string
		change func(*registrationSemanticProgram)
		allow  bool
	}{
		{name: "virgin", allow: true},
		{name: "mirror repair", change: func(p *registrationSemanticProgram) { p.Before.Scopes = p.After.Scopes }},
		{name: "retired source", change: func(p *registrationSemanticProgram) {
			p.Before.Retirements = append(p.Before.Retirements, registrationReceiptRetirement{})
		}},
		{name: "custody transfer", change: func(p *registrationSemanticProgram) { p.WithdrawalCustody = &registrationWithdrawalCustody{} }},
		{name: "sibling project", change: func(p *registrationSemanticProgram) { p.After.Scopes[0].Project = "prj456" }},
		{name: "foreign account", change: func(p *registrationSemanticProgram) { p.After.Scopes[0].Account = "acc456" }},
		{name: "different type", change: func(p *registrationSemanticProgram) { p.After.Scopes[0].Type = "iori_application" }},
		{name: "missing after mirror", change: func(p *registrationSemanticProgram) { p.After.Mirror = nil }},
		{name: "new mirror missing", change: func(p *registrationSemanticProgram) { p.Images[0].New = json.RawMessage("null") }},
		{name: "new scope missing", change: func(p *registrationSemanticProgram) { p.Images[1].New = json.RawMessage("null") }},
		{name: "mirror update", change: func(p *registrationSemanticProgram) { p.Images[0].Operation = "UPDATE" }},
		{name: "no applied tuple", change: func(p *registrationSemanticProgram) { p.FoldImages = []registrationProgramImage{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := registrationSemanticProgram{}
			p.Before.Mirror, p.Before.Binding = json.RawMessage("null"), json.RawMessage("null")
			p.Before.Edges = []registrationProgramEdge{}
			p.Before.Scopes = []registrationProgramScope{}
			p.Before.Pointers = []registrationProgramPointer{}
			p.Before.Receipts = []registrationProgramReceipt{}
			p.Before.Facts = []registrationProgramFact{}
			p.Before.Retirements = []registrationReceiptRetirement{}
			p.After.Scopes = []registrationProgramScope{{
				registrationProgramCoordinate: coordinate, Project: point.project, Account: string(point.account),
			}}
			p.After.Pointers = []registrationProgramPointer{}
			p.After.Receipts = []registrationProgramReceipt{}
			p.After.Binding = json.RawMessage("null")
			mirror, err := json.Marshal(registrationProgramMirror{
				Type: point.dotted, ID: point.objectID, Project: point.project, Account: string(point.account),
				Labels: map[string]string{}, AccessLabels: map[string]string{}, Version: "2026-12-10T00:00:00Z",
			})
			require.NoError(t, err)
			p.After.Mirror = mirror
			scope, err := json.Marshal(p.After.Scopes[0])
			require.NoError(t, err)
			required := true
			p.Images = []registrationProgramImage{
				{Table: "resource_mirror", Operation: "INSERT", Old: json.RawMessage("null"), New: mirror, Required: &required},
				{Table: "resource_registration_scope", Operation: "INSERT", Old: json.RawMessage("null"), New: scope, Required: &required},
			}
			unconditional := ""
			fact, err := json.Marshal(registrationProgramFact{
				registrationProgramCoordinate: coordinate, Relation: tuple.Relation, Subject: tuple.User,
				Condition: &unconditional, Params: map[string]json.RawMessage{},
			})
			require.NoError(t, err)
			p.FoldImages = []registrationProgramImage{{
				Table: "relation_fact", Operation: "INSERT", Old: json.RawMessage("null"), New: fact, Required: &required,
			}}
			if tc.change != nil {
				tc.change(&p)
			}
			ok, err := p.provesInitialRegistration(point, tuple)
			require.NoError(t, err)
			require.Equal(t, tc.allow, ok)
		})
	}
}

func TestScopedRegistrationRequiresHeldProjectAdminOfAccountOwner(t *testing.T) {
	const (
		accountID = "acc00000000000000001"
		projectID = "prj00000000000000001"
		ownerID   = "usr00000000000000001"
		otherUser = "usr00000000000000002"
	)
	point := &registrationInitialPoint{account: accountID, project: projectID}
	owner := domain.Subject{Type: domain.SubjectTypeUser, ID: ownerID}
	project := domain.ScopeAnchor{Type: "project", ID: point.project}
	tuple := domain.MembershipTuple{Object: "project:" + projectID, Relation: "admin", User: "user:" + ownerID}
	role := domain.Role{ID: domain.ClusterAdminRoleID, IsSystem: true, ClusterID: domain.ClusterSingletonID,
		Lifecycle: domain.RoleLifecycle{State: domain.RoleLifecycleDeclared},
		Rules:     domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}
	binding := domain.AccessBinding{ID: "acb00000000000000001", RoleID: role.ID, SubjectType: owner.Type, SubjectID: owner.ID,
		Scope: domain.ScopeProject, ResourceType: "project", ResourceID: point.project,
		Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true}, Subjects: []domain.Subject{owner}}
	for _, tc := range []struct {
		name   string
		change func(*initialRegistrationCapture)
		allow  bool
	}{
		{name: "held bootstrap grant", allow: true},
		{name: "unfolded grant", change: func(c *initialRegistrationCapture) { c.ancestors = nil }},
		{name: "different project", change: func(c *initialRegistrationCapture) { c.ledgerHolders[0].binding.ResourceID = "prj00000000000000002" }},
		{name: "different owner", change: func(c *initialRegistrationCapture) { c.ledgerHolders[0].recipient.ID = otherUser }},
		{name: "pending", change: func(c *initialRegistrationCapture) {
			c.ledgerHolders[0].binding.Status = domain.AccessBindingStatusPending
		}},
		{name: "authored grant", change: func(c *initialRegistrationCapture) { c.ledgerHolders[0].binding.GrantedByUserID = otherUser }},
		{name: "different role", change: func(c *initialRegistrationCapture) { c.ledgerHolders[0].role.ID = "rol00000000000000002" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &initialRegistrationCapture{
				accountOwner: granteffect.Direct{SourceID: string(kaname.CanonicalAccountOwner) + ":" + accountID,
					ObjectType: "account", ObjectID: accountID, Relation: "owner", Recipient: owner},
				ancestors: []initialRegistrationAncestorSources{{coordinate: project, facts: []resourceSourceRow{{
					value: json.RawMessage(`{"object_type":"project","object_id":"` + projectID +
						`","relation":"admin","subject":"user:` + ownerID + `","condition_name":"","condition_params":{}}`),
				}}}},
				ledgerHolders: []initialRegistrationLedgerHolder{{tuple: tuple, binding: binding, role: role, recipient: owner}},
			}
			if tc.change != nil {
				tc.change(c)
			}
			ids, err := c.canonicalRegistrationOwnerBindings(point, time.Now(), granteffect.NewProofBudget())
			require.NoError(t, err)
			require.Equal(t, tc.allow, ids[string(binding.ID)])
		})
	}
}
