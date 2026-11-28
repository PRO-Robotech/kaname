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
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockHeldSourcesUseOneFinalClock(t *testing.T) {
	issued := time.Unix(1700000000, 0).UTC()
	until := issued.Add(time.Second)
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-held------------"}
	group := domain.Subject{Type: domain.SubjectTypeGroup, ID: "grp-held------------"}
	role := domain.Role{ID: "rol-held------------"}
	direct := grantsource.BindingSource{
		Binding:   domain.AccessBinding{ID: "acb-direct----------", Status: domain.AccessBindingStatusActive, RoleID: role.ID, ExpiresAt: &until},
		Recipient: target, Role: &role,
	}
	inherited := grantsource.BindingSource{
		Binding:   domain.AccessBinding{ID: "acb-inherited-------", Status: domain.AccessBindingStatusActive, System: true, GrantedRelation: "viewer"},
		Recipient: group,
	}
	s := &userUnblockHeldSources{
		target: target, cutoff: issued,
		population: grantsource.RestorePopulation{Bindings: []grantsource.BindingSource{direct, inherited}},
		cluster: &serviceAccountStateClusterGrant{
			present: true, id: "cag_0000000000000he1d", grantedUntil: pgtype.Timestamptz{Time: until, Valid: true},
		},
		projections: map[domain.RoleID]restoreRoleProjection{role.ID: {checkpoint: granteffect.ProjectionCheckpoint{ModelID: "held"}}},
	}
	fact := restoreStandingFact{"account", "acc-held", "editor", "user:usr-held------------"}
	s.standing = []restoreStandingFact{fact}
	s.materialized.facts = []serviceAccountMaterializedSource{{
		binding: direct.Binding.ID, objectType: fact.objectType, objectID: fact.objectID,
		relation: fact.relation, subject: fact.subject, factState: "held",
	}}
	_, err := s.sourcesAt(issued)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	before, err := s.sourcesAt(until.Add(-time.Microsecond))
	require.NoError(t, err)
	require.Equal(t, []grantsource.BindingSource{direct, inherited}, before.bindings)
	require.Equal(t, "held", before.projections[role.ID].ModelID)
	require.Equal(t, kaname.CanonicalClusterAdmin, before.direct[1].SourceKind)
	require.Equal(t, &until, before.direct[1].ExpiresAt)

	expired, err := s.sourcesAt(until)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed, "expired source still has a standing native fact")
	require.Nil(t, expired)
	s.standing = nil
	s.materialized.facts[0].factState = ""
	after, err := s.sourcesAt(until)
	require.NoError(t, err)
	require.Equal(t, []grantsource.BindingSource{inherited}, after.bindings)
	require.Empty(t, after.projections)
	require.Len(t, after.direct, 1)
	require.Equal(t, kaname.CanonicalUserSelf, after.direct[0].SourceKind)
}
