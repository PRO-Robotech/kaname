// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockSharedClassRestoresOnlySameReadEffects(t *testing.T) {
	bundle := nativeBoundaryBundle(t)
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva_operator--------"}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_blocked---------"}
	class := domain.Subject{Type: domain.SubjectTypeSystemClass, ID: domain.ClassAuthenticated}
	base := restoreStandingFact{"cluster", domain.ClusterSingletonID, "viewer", domain.SpeakerAuthenticated}
	census := userUnblockClassSources{captured: true, leaves: []restoreStandingFact{base}, bindings: []grantsource.BindingSource{{
		Recipient: class, Binding: domain.AccessBinding{ID: "acb_cluster_viewer--", System: true, GrantedRelation: "viewer",
			ResourceType: "cluster", ResourceID: domain.ClusterSingletonID},
	}}}
	verify := func(actor domain.Subject) error {
		return census.verify(t.Context(), bundle, actor, target, time.Now(), granteffect.NewProofBudget())
	}
	require.NoError(t, verify(actor))
	require.NoError(t, verify(domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_operator--------"}))
	require.ErrorIs(t, verify(class), kaname.ErrSourceUnconfirmed)
	census.leaves[0].subject = domain.LegacyPublicWildcardWord
	require.ErrorIs(t, verify(actor), kaname.ErrSourceUnconfirmed)
	census.leaves[0] = base
	census.leaves[0].relation = "system_admin"
	require.ErrorIs(t, verify(actor), kaname.ErrSourceUnconfirmed)
}
