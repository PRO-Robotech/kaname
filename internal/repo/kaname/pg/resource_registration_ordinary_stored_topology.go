// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"maps"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type registrationStoredAncestor struct {
	typ, id string
	depth   int
}

// Stored parent edges additionally feed the role materializer. A newly
// persisted edge through an unchanged folded path can widen that projection
// independently. The paired pointer image alone has no OLD proof for it.
func confirmOrdinaryStoredTopology(old, next *granteffect.ResourceRegistrationImage, program registrationSemanticProgram,
	custody *registrationWithdrawalCustody,
) error {
	previous := storedRegistrationAncestors(program.Before.Edges)
	current := storedRegistrationAncestors(program.After.Edges)
	if !maps.Equal(previous, current) {
		oldPaths := registrationAncestorCoordinates(old)
		nextPaths := registrationAncestorCoordinates(next)
		for edge := range previous {
			if !oldPaths[edge] {
				return kaname.ErrSourceUnconfirmed
			}
		}
		for edge := range current {
			if !nextPaths[edge] || (!previous[edge] && oldPaths[edge]) {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	oldScopes := storedRegistrationScopes(program.Before.Scopes)
	nextScopes := storedRegistrationScopes(program.After.Scopes)
	if !maps.Equal(oldScopes, nextScopes) {
		for scope := range oldScopes {
			// A signed withdrawal leaves this one stored scope but no OLD
			// serving object. Replacing it does not establish any prior right.
			if old == nil && custody != nil && scope == [2]string{custody.Project, custody.Account} {
				continue
			}
			if !registrationImageContainsScope(old, scope) {
				return kaname.ErrSourceUnconfirmed
			}
		}
		for _, row := range program.After.Scopes {
			scope := [2]string{row.Project, row.Account}
			contained := registrationImageContainsScope(next, scope)
			if custody != nil {
				_, contained = custody.destinationAccount(next, row)
			}
			if !contained ||
				(!oldScopes[scope] && registrationImageContainsScope(old, scope)) {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	return nil
}

func storedRegistrationAncestors(edges []registrationProgramEdge) map[registrationStoredAncestor]bool {
	out := make(map[registrationStoredAncestor]bool, len(edges))
	for _, edge := range edges {
		out[registrationStoredAncestor{typ: edge.Type, id: edge.ID, depth: edge.Depth}] = true
	}
	return out
}

func registrationAncestorCoordinates(image *granteffect.ResourceRegistrationImage) map[registrationStoredAncestor]bool {
	out := make(map[registrationStoredAncestor]bool)
	if image != nil {
		for _, ancestor := range image.Ancestors {
			depth := len(ancestor.Path)
			out[registrationStoredAncestor{typ: ancestor.Path[depth-1].To, id: ancestor.Object.ObjectID, depth: depth}] = true
		}
	}
	return out
}

func storedRegistrationScopes(scopes []registrationProgramScope) map[[2]string]bool {
	out := make(map[[2]string]bool, len(scopes))
	for _, scope := range scopes {
		out[[2]string{scope.Project, scope.Account}] = true
	}
	return out
}

func registrationImageContainsScope(image *granteffect.ResourceRegistrationImage, scope [2]string) bool {
	return image != nil && (scope[0] == "" || image.Object.ParentProjectID == scope[0]) &&
		image.Object.IsContainedIn(domain.ScopeAnchor{Type: "account", ID: scope[1]})
}
