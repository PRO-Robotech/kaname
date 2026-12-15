// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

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
