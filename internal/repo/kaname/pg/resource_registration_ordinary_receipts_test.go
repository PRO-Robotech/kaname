// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRegistrationRecognizesOnlyExactIoriRetirement(t *testing.T) {
	const account, project = "acc00000000000000001", "prj00000000000000001"
	const objectType, objectID = "iori_application", "iap-0123456789abcdefg"
	coordinate := registrationProgramCoordinate{Type: objectType, ID: objectID}
	scope := domain.ContainerScope{Registered: true, ProjectID: project, AccountID: account}
	for _, tc := range []struct {
		name   string
		modify func(*resourceRegistrationPreparation, *registrationSemanticProgram)
		allow  bool
	}{
		{name: "exact retired object", allow: true},
		{name: "foreign project", modify: func(_ *resourceRegistrationPreparation, p *registrationSemanticProgram) {
			p.Before.Scopes[0].Project = "prj00000000000000002"
		}},
		{name: "foreign account", modify: func(p *resourceRegistrationPreparation, _ *registrationSemanticProgram) {
			p.oldScopes[0].AccountID = "acc00000000000000002"
		}},
		{name: "foreign parent pointer", modify: func(_ *resourceRegistrationPreparation, p *registrationSemanticProgram) {
			p.Before.Retirements[0].Subject = "project:prj00000000000000002"
		}},
		{name: "other object", modify: func(_ *resourceRegistrationPreparation, p *registrationSemanticProgram) {
			p.Before.Retirements[0].ID = "iap-0123456789abcdefh"
		}},
		{name: "present mirror", modify: func(_ *resourceRegistrationPreparation, p *registrationSemanticProgram) {
			p.Before.Mirror = json.RawMessage(`{}`)
		}},
		{name: "absent marker", modify: func(_ *resourceRegistrationPreparation, p *registrationSemanticProgram) {
			p.Before.Retirements = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			preparation := resourceRegistrationPreparation{
				module: resourceModuleIdentity{serviceName: "iori", catalogModule: "iori", actor: authzguard.ServiceAccountIDForService("iori")},
				catalog: resourceCatalogRow{live: true, policy: domain.WritePolicy{PermanentProject: true},
					identity: domain.CatalogTypeIdentity{Module: "iori", Dotted: "iori.application", ObjectType: objectType}},
				row: service.ResourceMirrorRow{ObjectType: "iori.application", ObjectID: objectID,
					ParentAccountID: account, ParentProjectID: project},
				oldScopes: []domain.ContainerScope{scope}, newScopes: []domain.ContainerScope{scope},
				input: kaname.ResourceDecisionIntent{Action: kaname.ResourceDecisionRegister,
					Tuple: service.RelationTuple{Object: objectType + ":" + objectID, Relation: "project", User: "project:" + project}},
			}
			program := registrationSemanticProgram{}
			program.Before.Mirror = json.RawMessage("null")
			program.Before.Scopes = []registrationProgramScope{{registrationProgramCoordinate: coordinate, Project: project, Account: account}}
			program.Before.Retirements = []registrationReceiptRetirement{{registrationProgramCoordinate: coordinate,
				Relation: "project", Subject: "project:" + project, Through: "2026-12-10T00:00:00Z"}}
			if tc.modify != nil {
				tc.modify(&preparation, &program)
			}
			require.Equal(t, tc.allow, preparation.hasExactRetiredIoriReplay(program))
		})
	}
}

func TestOrdinaryRegistrationReceiptsRequireActualScopesAndRetirementOrder(t *testing.T) {
	root, _, program := registrationSemanticProgramFixture(t)
	coordinate := registrationProgramCoordinate{Type: "registry_repository", ID: root.ID}
	active, versionless, invalidation := true, false, ""
	receipt := registrationProgramReceipt{
		registrationProgramCoordinate: coordinate,
		Kind:                          domain.RegistrationOwnerReceipt, Module: "registry", CatalogType: root.Type,
		Relation: "owner", SubjectType: domain.SubjectTypeUser, SubjectID: "usr_target----------",
		Scopes: []domain.ContainerScope{{Registered: true, AccountID: "acc_a---------------", ProjectID: "prj_a---------------"}},
		Active: &active, Versionless: &versionless, Invalidation: &invalidation, Version: registrationBeforeVersion, Receipt: 1,
	}
	census := ordinaryRegistrationEffectCensus{work: granteffect.NewProofBudget()}
	state := ordinaryRegistrationExternalState{
		coordinate: domain.ScopeAnchor{Type: coordinate.Type, ID: coordinate.ID},
		mirror:     &registrationProgramMirror{Type: root.Type, ID: root.ID, Version: registrationAfterVersion},
		scopes:     program.Before.Scopes,
		receipts:   []registrationProgramReceipt{receipt},
		module:     "registry",
	}
	grants, err := census.externalRegistrationGrants(state)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	for source := range grants {
		require.Equal(t, domain.ScopeAnchor{Type: "project", ID: "prj_a---------------"}, source.scope)
		require.Equal(t, receipt.SubjectID, source.source.Recipient.ID)
	}

	state.retirements = []registrationReceiptRetirement{{
		registrationProgramCoordinate: coordinate, Relation: "owner", Subject: "user:usr_target----------", Through: registrationBeforeVersion,
	}}
	grants, err = census.externalRegistrationGrants(state)
	require.NoError(t, err)
	require.Empty(t, grants)

	state.retirements = nil
	state.scopes[0].Account = "acc_other-----------"
	_, err = census.externalRegistrationGrants(state)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}
