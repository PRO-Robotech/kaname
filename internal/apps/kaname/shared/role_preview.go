// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RoleSegmentObservation is the segment census shared by preview and integrity.
type RoleSegmentObservation struct {
	Declared   int
	Unresolved []domain.RoleSegment
}

// AttachRolePreview uses the reader that supplied or wrote the roles and the
// catalog facts pinned by the caller. The returned observation also supplies
// read-side integrity fields without a second segment query.
func AttachRolePreview(ctx context.Context, rd kanamerepo.Reader, facts *catalog.Facts, roles []domain.Role) (map[domain.RoleID]RoleSegmentObservation, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	if facts == nil {
		return nil, iamerr.Wrapf(iamerr.ErrInternal, "Role preview catalog unavailable")
	}
	observed := make(map[domain.RoleID]RoleSegmentObservation, len(roles))
	segments := make([]domain.RoleSegment, 0, len(roles))
	for _, r := range roles {
		declared := domain.SegmentsOf(r.ID, r.Rules)
		observed[r.ID] = RoleSegmentObservation{Declared: len(declared)}
		for _, s := range declared {
			// The catalog resolves container actions through their parent
			// relation. They count as declared, with no row in role_verb.
			if _, ok := facts.ContainerVerb(s.ObjectType, s.Verb); !ok {
				segments = append(segments, s)
			}
		}
	}
	var unresolved map[domain.RoleID][]domain.RoleSegment
	if len(segments) > 0 {
		var err error
		unresolved, err = rd.Roles().UnresolvedSegments(ctx, segments)
		if err != nil {
			return nil, err
		}
	}
	lookup := facts.RolePreviewLookup()
	tierOnly := authzmap.TierOnlyVerbClasses()
	for i := range roles {
		r := &roles[i]
		obs := observed[r.ID]
		obs.Unresolved = unresolved[r.ID]
		observed[r.ID] = obs
		r.TypeVerbs = lookup
		r.SetPreviewSegments(obs.Unresolved, tierOnly)
	}
	return observed, nil
}
