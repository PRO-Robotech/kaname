// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"fmt"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type membershipResumeEffectSet struct {
	set                  granteffect.Set
	expiresAt            *time.Time
	owner                domain.AccountID
	scope                domain.ScopeAnchor
	objectType, objectID string
}

var errMembershipPartialCoverage = fmt.Errorf("%w: partial coverage by confirmed membership sources", kaname.ErrSourceUnconfirmed)

// returningMembershipEffect recognizes exact whole-source deltas. An old
// path with a shorter lifetime cannot cover the grant that outlives it.
func returningMembershipEffect(work *granteffect.ProofBudget, candidate membershipResumeEffectSet,
	independent, uncertain []membershipResumeEffectSet,
) (bool, error) {
	var stable granteffect.UnionBuilder
	hasStable, possibleOverlap := false, false
	for _, held := range independent {
		disjoint, err := membershipResumeSetsDisjoint(work, candidate, held)
		if err != nil {
			return false, err
		}
		if disjoint {
			continue
		}
		possibleOverlap = true
		if held.expiresAt != nil && (candidate.expiresAt == nil || held.expiresAt.Before(*candidate.expiresAt)) {
			continue
		}
		if err := stable.Add(held.set); err != nil {
			return false, kaname.ErrSourceReadLimit
		}
		hasStable = true
	}
	if hasStable {
		result := work.Prove(stable.Build(), candidate.set)
		switch {
		case result.Status == grantcoverage.Proved:
			return false, nil
		case result.Reason == grantcoverage.ReasonLimit || result.Reason == grantcoverage.ReasonWorkLimit:
			return false, kaname.ErrSourceReadLimit
		}
	}
	for _, held := range uncertain {
		disjoint, err := membershipResumeSetsDisjoint(work, candidate, held)
		if err != nil {
			return false, err
		}
		if !disjoint {
			return false, fmt.Errorf("%w: membership resume has an unconfirmed independent source", kaname.ErrSourceUnconfirmed)
		}
	}
	if possibleOverlap {
		return false, errMembershipPartialCoverage
	}
	return true, nil
}

func membershipResumeSetsDisjoint(work *granteffect.ProofBudget, a, b membershipResumeEffectSet) (bool, error) {
	if !work.Charge(1) {
		return false, kaname.ErrSourceReadLimit
	}
	if !a.set.Complete() || !b.set.Complete() || a.set.Identity() != b.set.Identity() {
		return false, nil
	}
	right := b.set.Effects()
	for _, l := range a.set.Effects() {
		for _, r := range right {
			if !work.Charge(1) {
				return false, kaname.ErrSourceReadLimit
			}
			disjoint, err := membershipResumeCellsDisjoint(work, a, b, l, r)
			if err != nil || !disjoint {
				return false, err
			}
		}
	}
	return true, nil
}

func membershipResumeCellsDisjoint(work *granteffect.ProofBudget, a, b membershipResumeEffectSet, l, r granteffect.Effect) (bool, error) {
	if l.Kind != r.Kind || l.Type != r.Type {
		return true, nil
	}
	switch l.Kind {
	case granteffect.CreateBinding:
		return l.Anchor != r.Anchor, nil
	case granteffect.BindRole:
		return l.Anchor != r.Anchor || l.RoleID != r.RoleID, nil
	case granteffect.ApplyAccessLabel:
		return l.Anchor != r.Anchor || l.DefinitionID != r.DefinitionID, nil
	case granteffect.Use:
		if l.Action != r.Action &&
			!(l.Action.Kind == grantcoverage.AllVerbs && r.Action.Kind == grantcoverage.Verb) &&
			!(r.Action.Kind == grantcoverage.AllVerbs && l.Action.Kind == grantcoverage.Verb) {
			return true, nil
		}
	}
	for _, x := range l.Constraints {
		for _, y := range r.Constraints {
			if !work.Charge(1 + len(x.Path) + len(y.Path)) {
				return false, kaname.ErrSourceReadLimit
			}
			// A path may fan out to multiple values. Only compare proved
			// single-valued coordinates or the question object itself.
			if x.Type != y.Type || len(x.Path) != 0 || len(y.Path) != 0 {
				continue
			}
			if a.owner != "" && b.owner != "" && a.owner != b.owner && a.owns(x) && b.owns(y) {
				return true, nil
			}
			if !work.Charge(len(x.Region.Objects.IDs) + len(y.Region.Objects.IDs) + len(x.Region.Labels) + len(x.Region.AccessLabels)) {
				return false, kaname.ErrSourceReadLimit
			}
			if membershipResumeRegionsDisjoint(x.Region, y.Region) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s membershipResumeEffectSet) owns(c granteffect.Constraint) bool {
	switch c.Type {
	case "account", "project", "iam_group", "group", "iam_service_account", "iam_role", "iam_access_binding", "membership":
	default:
		// Global IAM users and arbitrary external parent graphs have no
		// such single-owner proof.
		return false
	}
	if c.Within != nil && *c.Within == s.scope && (s.scope.Type == "account" || s.scope.Type == "project") {
		return true
	}
	return c.Type == s.objectType && c.Region.Objects.Kind == grantcoverage.ObjectIDs &&
		len(c.Region.Objects.IDs) == 1 && c.Region.Objects.IDs[0] == s.objectID
}

func membershipResumeRegionsDisjoint(a, b grantcoverage.Region) bool {
	if a.Creator.Kind == grantcoverage.ExactCreator && b.Creator.Kind == grantcoverage.ExactCreator && a.Creator.Subject != b.Creator.Subject {
		return true
	}
	for _, labels := range [][2]map[string]string{{a.Labels, b.Labels}, {a.AccessLabels, b.AccessLabels}} {
		for key, value := range labels[0] {
			if other, ok := labels[1][key]; ok && other != value {
				return true
			}
		}
	}
	if a.Objects.Kind != grantcoverage.ObjectIDs || b.Objects.Kind != grantcoverage.ObjectIDs {
		return false
	}
	ids := make(map[string]bool, len(a.Objects.IDs))
	for _, id := range a.Objects.IDs {
		ids[id] = true
	}
	return !slices.ContainsFunc(b.Objects.IDs, func(id string) bool { return ids[id] })
}
