// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRegistrationCustodyConfirmsExactPhysicalTransfer(t *testing.T) {
	for name, change := range map[string]func(*ordinaryRegistrationRecipients, *registrationSemanticProgram){
		"older version": func(c *ordinaryRegistrationRecipients, _ *registrationSemanticProgram) {
			c.registration.row.SourceVersion = c.registration.row.SourceVersion.Add(-2 * time.Second)
		},
		"equal version": func(c *ordinaryRegistrationRecipients, _ *registrationSemanticProgram) {
			c.registration.row.SourceVersion = c.registration.row.SourceVersion.Add(-time.Second)
		},
		"retained mirror": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.Before.Mirror = p.After.Mirror
		},
		"former root fact": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.Before.Facts = []registrationProgramFact{{Relation: "project", Subject: "project:prj_a---------------"}}
		},
		"wrong witness account": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.WithdrawalCustody.Account = "acc_c"
		},
		"older cutoff": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.WithdrawalCustody.DeleteThrough = p.WithdrawalCustody.RemovedVersion
		},
		"missing physical delete": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.Images = append(p.Images[:1], p.Images[2:]...)
		},
		"different physical labels": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.Images[0].New = bytes.Replace(p.Images[0].New, []byte(`"labels":{}`), []byte(`"labels":{"team":"unmatched"}`), 1)
		},
		"stale folded project": func(_ *ordinaryRegistrationRecipients, p *registrationSemanticProgram) {
			p.FoldImages[0].Required = new(bool)
		},
		"permanent history": func(c *ordinaryRegistrationRecipients, _ *registrationSemanticProgram) {
			rows := c.registration.parents.catalogs["registry_repository"].rows
			rows[0].projectBindingsHeld = true
		},
		"wrong receipt in RR": func(c *ordinaryRegistrationRecipients, _ *registrationSemanticProgram) {
			c.source.entries[resourceSourceKey{kind: resourceSourceObjectRetirement, typ: "registry_repository", id: "r"}] = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			captured, tuple, program := ordinaryRegistrationCustodyFixture(t)
			change(captured, &program)
			_, err := captured.confirmWithdrawalCustody(tuple, program)
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		})
	}

	captured, tuple, program := ordinaryRegistrationCustodyFixture(t)
	held, err := captured.confirmWithdrawalCustody(tuple, program)
	require.NoError(t, err)
	require.NotNil(t, held)
	require.True(t, sameRegistrationWithdrawalCustody(held, program.WithdrawalCustody))
	program.WithdrawalCustody.RemovedVersion = program.WithdrawalCustody.DeleteThrough
	require.False(t, sameRegistrationWithdrawalCustody(held, program.WithdrawalCustody))
}

func TestOrdinaryRegistrationCustodyUsesCanonicalPathWithOmittedClaims(t *testing.T) {
	_, _, program := ordinaryRegistrationCustodyFixture(t)
	project := authzmodel.EffectHop{From: "registry_repository", Pointer: "project", To: "project"}
	account := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	image := &granteffect.ResourceRegistrationImage{
		Object: domain.MirrorObject{ObjectType: "registry.repository", ObjectID: "r"},
		Ancestors: []granteffect.RegistrationAncestor{
			{Path: []authzmodel.EffectHop{project}, Object: domain.MirrorObject{
				ObjectType: "iam.project", ObjectID: "prj_b---------------", ParentAccountIDs: []string{"acc_b---------------"},
			}},
			{Path: []authzmodel.EffectHop{project, account}, Object: domain.MirrorObject{
				ObjectType: "iam.account", ObjectID: "acc_b---------------", ParentAccountIDs: []string{"acc_b---------------"},
			}},
		},
	}
	require.NoError(t, confirmOrdinaryStoredTopology(nil, image, program, program.WithdrawalCustody))
	require.Empty(t, image.Object.ParentProjectID)
	require.Empty(t, image.Object.ParentAccountIDs)
	require.ErrorIs(t, confirmOrdinaryStoredTopology(nil, image, program, nil), kaname.ErrSourceUnconfirmed)

	image.Ancestors[1].Object.ObjectID = "acc_a---------------"
	require.ErrorIs(t, confirmOrdinaryStoredTopology(nil, image, program, program.WithdrawalCustody), kaname.ErrSourceUnconfirmed)
}

func ordinaryRegistrationCustodyFixture(t *testing.T) (*ordinaryRegistrationRecipients, service.RelationTuple, registrationSemanticProgram) {
	t.Helper()
	_, tuple, program := registrationSemanticProgramFixture(t)
	tuple.Relation, tuple.User = "project", "project:prj_b---------------"
	coordinate := registrationProgramCoordinate{Type: "registry_repository", ID: "r"}
	oldScope := registrationProgramScope{registrationProgramCoordinate: coordinate, Project: "prj_a---------------", Account: "acc_a---------------"}
	newScope := registrationProgramScope{registrationProgramCoordinate: coordinate, Project: "prj_b---------------", Account: "acc_b---------------"}
	program.WithdrawalCustody = &registrationWithdrawalCustody{
		registrationProgramCoordinate: coordinate, Project: oldScope.Project, Account: oldScope.Account, CatalogType: "registry.repository",
		RemovedVersion: "2026-11-27T00:00:00Z", DeleteThrough: "2026-11-27T00:00:01Z",
	}
	program.Before.Mirror = json.RawMessage(`null`)
	program.Before.Edges, program.After.Edges = []registrationProgramEdge{}, []registrationProgramEdge{}
	program.Before.Scopes, program.After.Scopes = []registrationProgramScope{oldScope}, []registrationProgramScope{newScope}
	program.Before.Facts = []registrationProgramFact{}
	program.Before.Retirements = []registrationReceiptRetirement{{
		registrationProgramCoordinate: coordinate, Relation: "project", Subject: "project:prj_a---------------", Through: program.WithdrawalCustody.DeleteThrough,
	}}
	program.After.Mirror = json.RawMessage(`{"object_type":"registry.repository","object_id":"r","parent_project_id":"","parent_account_id":"","labels":{},"access_labels":{},"source_version":"2026-11-27T00:00:02Z"}`)
	encode := func(value any) json.RawMessage {
		data, err := json.Marshal(value)
		require.NoError(t, err)
		return data
	}
	required, null := true, json.RawMessage(`null`)
	program.Images = []registrationProgramImage{
		{Table: "resource_mirror", Operation: "INSERT", Required: &required, Old: null, New: program.After.Mirror},
		{Table: "resource_registration_scope", Operation: "DELETE", Required: &required, Old: encode(oldScope), New: null},
		{Table: "resource_registration_scope", Operation: "INSERT", Required: &required, Old: null, New: encode(newScope)},
	}
	program.FoldImages = []registrationProgramImage{{
		Table: "relation_fact", Operation: "INSERT", Required: &required, Old: null,
		New: json.RawMessage(`{"object_type":"registry_repository","object_id":"r","relation":"project","subject":"project:prj_b---------------","condition_name":"","condition_params":{}}`),
	}}
	key := domain.ScopeAnchor{Type: coordinate.Type, ID: coordinate.ID}
	source := &resourceSourceCapture{sealed: true, entries: map[resourceSourceKey][]resourceSourceRow{
		{kind: resourceSourceProjectBinding, typ: key.Type, id: key.ID}:      nil,
		{kind: resourceSourceMirror, typ: "registry.repository", id: key.ID}: nil,
		{kind: resourceSourceRegistrationScopes, typ: key.Type, id: key.ID}:  {{value: encode(oldScope)}},
		{kind: resourceSourceObjectRetirement, typ: key.Type, id: key.ID}:    {{value: encode(program.Before.Retirements[0])}},
	}}
	version, err := time.Parse(time.RFC3339, "2026-11-27T00:00:02Z")
	require.NoError(t, err)
	catalog := resourceCatalogRow{live: true, identity: domain.CatalogTypeIdentity{Dotted: "registry.repository", Module: "registry", ObjectType: key.Type}}
	preparation := &resourceRegistrationPreparation{
		input:     kaname.ResourceDecisionIntent{Action: kaname.ResourceDecisionRegister, Tuple: tuple},
		catalog:   catalog,
		row:       service.ResourceMirrorRow{ObjectType: "registry.repository", ObjectID: key.ID, SourceVersion: version},
		parents:   &resourceParentCapture{catalogs: map[string]*resourceCatalogCapture{key.Type: {rows: []resourceCatalogRow{catalog}}}},
		oldScopes: []domain.ContainerScope{{Registered: true, ProjectID: oldScope.Project, AccountID: oldScope.Account}},
		newScopes: []domain.ContainerScope{{Registered: true, ProjectID: newScope.Project, AccountID: newScope.Account}},
	}
	return &ordinaryRegistrationRecipients{
		initialRegistrationCapture: &initialRegistrationCapture{initialRegistrationBindingCensus: &initialRegistrationBindingCensus{
			registration: preparation, source: source,
		}},
		topology: &ordinaryRegistrationTopology{coordinate: key, nodes: map[domain.ScopeAnchor]*ordinaryRegistrationTopologyNode{
			key: {facts: program.Before.Facts},
		}},
	}, tuple, program
}
