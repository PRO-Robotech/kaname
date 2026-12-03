// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
)

func TestServiceAccountRestorePlatformWildcardNeedsExplicitStanding(t *testing.T) {
	bundle := metadataPolicyBundle(t)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_issuer"}
	target := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_target"}
	scope := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	role := domain.Role{
		ID: "rol_platform", ClusterID: domain.ClusterSingletonID, IsSystem: true,
		Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"get"}}},
	}
	source := grantsource.BindingSource{
		Binding: domain.AccessBinding{ID: "acb_restore", RoleID: role.ID,
			ResourceType: "cluster", ResourceID: scope.ID, Status: domain.AccessBindingStatusActive,
			Target: domain.AccessTarget{AllInScope: true}},
		Recipient: target, Role: &role, CapabilityVersion: 1,
	}
	effect, proposed, err := compileIdentityRestoreBinding(bundle, target, source, scope, granteffect.NewProofBudget())
	require.NoError(t, err)
	require.False(t, effect.Complete())
	require.Empty(t, effect.Effects(), "cluster suppression cannot skip issuer proof")
	obligations := effect.Obligations()
	require.True(t, serviceAccountRestoreWildcard(proposed, obligations))
	missingVerb := granteffect.Obligation{Code: "catalog_verb", Detail: "iam.role.get"}
	require.True(t, serviceAccountRestoreWildcard(proposed, append(obligations, missingVerb)))
	require.False(t, serviceAccountRestoreWildcard(proposed, []granteffect.Obligation{missingVerb}))
	require.False(t, serviceAccountRestoreWildcard(proposed, append(obligations, granteffect.Obligation{Code: "model_plan"})))
	require.False(t, serviceAccountRestoreWildcard(nil, obligations))

	needsIssuer := errors.New("issuer census required")
	w := metadataPolicyWriter{bundle: bundle, at: time.Now().UTC(), admit: needsIssuer}
	restore := func() error {
		return RequireServiceAccountRestoreGrant(t.Context(), w, actor, target, []grantsource.BindingSource{source}, nil, granteffect.NewProofBudget())
	}
	require.ErrorIs(t, restore(), needsIssuer)
	role.Rules = domain.Rules{{Module: "iam", Resources: []string{"*"}, Verbs: []string{"get"}}}
	require.ErrorIs(t, restore(), iamerr.ErrUnavailable)
}
