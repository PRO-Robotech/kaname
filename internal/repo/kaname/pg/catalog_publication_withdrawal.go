// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
)

// A source passes through both the role's verb index and the selector's
// own verbs. Start on (object_type, verb) and read retained selectors only
// for candidate roles. This uses the same two gates as relverdict; it does
// not enumerate objects, effective bindings or the scope graph.
const catalogBindingWithdrawalSelectors = `
	SELECT s.role_id, s.arm, s.resource_names, s.match_labels, s.match_access_labels,
	       coalesce(s.container_type, ''), coalesce(s.container_object_type, ''),
	       coalesce(s.container_arm, ''), s.container_resource_names,
	       s.container_match_labels, s.container_match_access_labels, s.created_by_subject,
	       source.removed, source.available
	FROM (SELECT DISTINCT role_id FROM kaname.role_verb
	      WHERE object_type = $1 AND verb = ANY($2::text[])) affected
	JOIN kaname.roles r ON r.id = affected.role_id AND r.live
	JOIN kaname.role_rule_selectors s ON s.role_id = r.id AND s.object_types @> ARRAY[$1::text]
	CROSS JOIN LATERAL (
	    SELECT coalesce(bool_or(v.verb = ANY($2::text[])), false),
	           coalesce(bool_or(v.verb = ANY($3::text[])), false)
	    FROM kaname.role_verb v
	    WHERE v.role_id = s.role_id AND v.object_type = $1
	      AND (s.verbs_by_type -> $1::text) ? v.verb
	) source(removed, available)
	WHERE source.removed OR source.available
	ORDER BY s.role_id, s.rule_fp`

func (w catalogPublicationWriter) EmitCatalogBindingWithdrawals(ctx context.Context, withdrawals []modulecatalog.CatalogBindingWithdrawal) error {
	roles := make(map[string]bool)
	for _, withdrawal := range withdrawals {
		if err := w.catalogRolesWithWithdrawnBindingSource(ctx, withdrawal, roles); err != nil {
			return fmt.Errorf("определить роли, потерявшие %s.%s: %w", withdrawal.ObjectType, withdrawal.Action, err)
		}
	}
	return w.emitRoleComposition(ctx, slices.Sorted(maps.Keys(roles)))
}

func (w catalogPublicationWriter) catalogRolesWithWithdrawnBindingSource(ctx context.Context, withdrawal modulecatalog.CatalogBindingWithdrawal, roles map[string]bool) error {
	rows, err := w.tx.Query(ctx, catalogBindingWithdrawalSelectors, withdrawal.ObjectType, withdrawal.Removed, withdrawal.Available)
	if err != nil {
		return err
	}
	defer rows.Close()
	var currentRole string
	var removed, available []catalogPublicationRegion
	recordRole := func() {
		if !roles[currentRole] && catalogPublicationLosesRegion(removed, available) {
			roles[currentRole] = true
		}
	}
	for rows.Next() {
		var id string
		var s catalogPublicationRegion
		var wasRemoved, staysAvailable bool
		if err := rows.Scan(&id, &s.object.kind, &s.object.names, &s.object.labels, &s.object.accessLabels,
			&s.containerType, &s.containerObjectType, &s.container.kind, &s.container.names,
			&s.container.labels, &s.container.accessLabels, &s.createdBySubject,
			&wasRemoved, &staysAvailable); err != nil {
			return err
		}
		if id != currentRole {
			recordRole()
			currentRole, removed, available = id, removed[:0], available[:0]
		}
		if wasRemoved {
			removed = append(removed, s)
		}
		if staysAvailable {
			available = append(available, s)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	recordRole()
	return nil
}

type catalogPublicationRegion struct {
	object              catalogPublicationArm
	containerType       string
	containerObjectType string
	container           catalogPublicationArm
	createdBySubject    bool
}

type catalogPublicationArm struct {
	kind         string
	names        []string
	labels       map[string]string
	accessLabels map[string]string
}

// A direct selector targets the object, and a nested selector targets its
// container. A grant that names the old target need not name a different one.
// Compare regions only within the same target axis; creator conditions can
// cover an old creator restriction but cannot replace an unrestricted grant.
// Regions are positive conjunctions. Test their least constrained witness
// for each explicitly named child/container; the union of any number of
// strictly stronger label or creator requirements cannot cover that witness.
func catalogPublicationLosesRegion(removed, available []catalogPublicationRegion) bool {
	for _, before := range removed {
		if before.object.empty() || (before.containerType != "" && before.container.empty()) {
			continue
		}
		var matching []catalogPublicationRegion
		for _, after := range available {
			if after.containerType == before.containerType && after.containerObjectType == before.containerObjectType &&
				(!after.createdBySubject || before.createdBySubject) {
				matching = append(matching, after)
			}
		}
		if before.object.kind != "names" {
			if !catalogPublicationCoversChild(before, "", matching) {
				return true
			}
			continue
		}
		for _, child := range before.object.names {
			if !catalogPublicationCoversChild(before, child, matching) {
				return true
			}
		}
	}
	return false
}

func catalogPublicationCoversChild(before catalogPublicationRegion, child string, available []catalogPublicationRegion) bool {
	var namedContainers map[string]bool
	for _, after := range available {
		if !after.object.covers(before.object, child) {
			continue
		}
		if before.containerType == "" || after.container.covers(before.container, "") {
			return true
		}
		if before.container.kind == "names" && after.container.kind == "names" {
			if namedContainers == nil {
				namedContainers = make(map[string]bool)
			}
			for _, id := range after.container.names {
				namedContainers[id] = true
			}
		}
	}
	if len(namedContainers) == 0 {
		return false
	}
	for _, id := range before.container.names {
		if !namedContainers[id] {
			return false
		}
	}
	return true
}

func (a catalogPublicationArm) empty() bool {
	return a.kind == "names" && len(a.names) == 0 || a.kind == "access_labels" && len(a.accessLabels) == 0
}

// covers compares against one named object or, when name is empty, the
// complete arm. Label and access-label conjunctions are independent axes.
func (a catalogPublicationArm) covers(before catalogPublicationArm, name string) bool {
	switch a.kind {
	case "anchor":
		return true
	case "names":
		return before.kind == "names" && name != "" && slices.Contains(a.names, name)
	case "labels":
		return before.kind == "labels" && catalogLabelSubset(a.labels, before.labels)
	case "access_labels":
		return before.kind == "access_labels" && !a.empty() && catalogLabelSubset(a.accessLabels, before.accessLabels)
	default:
		return false
	}
}

func catalogLabelSubset(required, actual map[string]string) bool {
	for key, value := range required {
		if found, exists := actual[key]; !exists || found != value {
			return false
		}
	}
	return true
}
