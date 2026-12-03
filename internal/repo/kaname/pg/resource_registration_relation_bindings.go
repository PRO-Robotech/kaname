// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type initialRegistrationRelationHoldSources struct {
	Scopes   []resourceProposalSource `json:"scopes"`
	Subjects []resourceProposalSource `json:"subjects"`
}

// A system binding grants its relation directly on its scope. The emitted
// ledger is independent evidence of materialization and can lag the binding.
func (p *resourceRegistrationPreparation) captureInitialRelationBindings(ctx context.Context, capture *initialRegistrationCapture) error {
	scopes := initialRegistrationBindingScopes(p.row.ParentProjectID, p.row.ParentAccountID)
	return captureInitialObjectRelationBindings(ctx, p.parents, capture, scopes)
}

func captureInitialObjectRelationBindings(ctx context.Context, parents *resourceParentCapture, capture *initialRegistrationCapture, scopes []domain.ScopeAnchor) error {
	holds := initialRegistrationRelationHoldSources{Scopes: make([]resourceProposalSource, 0, len(scopes)+1)}
	subjects := make(map[domain.AccessBindingID]resourceProposalSource)
	var bindings []domain.AccessBinding
	recipients, inputBytes := 0, 0
	keys := make([]resourceSourceKey, 0, len(scopes)+1)
	for _, scope := range scopes {
		keys = append(keys, resourceSourceKey{kind: resourceSourceRegistrationScopeRelations, typ: scope.Type, id: scope.ID})
	}
	keys = append(keys, resourceSourceKey{kind: resourceSourceRegistrationOtherClusterRelations, typ: "cluster", id: domain.ClusterSingletonID})
	for _, key := range keys {
		rows, err := parents.source.read(ctx, parents.tx, key)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			inputBytes += len(row.state) + len(row.value)
			if inputBytes > granteffect.MaxInputBytes {
				return kaname.ErrSourceReadLimit
			}
			var header struct {
				ID     domain.AccessBindingID     `json:"id"`
				Status domain.AccessBindingStatus `json:"status"`
			}
			if json.Unmarshal(row.value, &header) != nil || header.Status.Validate() != nil || !nativeQuestionToken(string(header.ID)) {
				return kaname.ErrSourceUnconfirmed
			}
			if header.Status == domain.AccessBindingStatusRevoked {
				// A surviving physical fact has its own holder census.
				continue
			}
			b, err := resourceCapturedBinding(row.value)
			if err != nil || b.RoleID != "" || b.RevokedAt != nil || key.kind == resourceSourceRegistrationOtherClusterRelations ||
				string(b.ResourceType) != key.typ || b.ResourceID != key.id || b.Scope.ValidateAgainst(key.typ, key.id) != nil ||
				!b.System || !nativeQuestionToken(b.GrantedRelation) || b.Target.Validate() != nil || len(b.Target.Resources) != 0 {
				return kaname.ErrSourceUnconfirmed
			}
			// The ledger reader uses this point witness as well. Bind the
			// two scans to the same complete physical row before merging.
			root, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: string(b.ID)})
			if err != nil {
				return err
			}
			if len(root) != 1 || root[0].state != row.state {
				return kaname.ErrSourceUnconfirmed
			}
			subjectKey := resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: string(b.ID)}
			if _, exists := subjects[b.ID]; exists {
				return kaname.ErrSourceUnconfirmed
			}
			subjectRows, err := parents.source.read(ctx, parents.tx, subjectKey)
			if err != nil {
				return err
			}
			if len(subjectRows) == 0 {
				return kaname.ErrSourceUnconfirmed
			}
			if len(subjectRows) > domain.MaxSubjectsPerBinding {
				return kaname.ErrSourceReadLimit
			}
			ordinals := make(map[int]bool, len(subjectRows))
			for _, child := range subjectRows {
				inputBytes += len(child.state) + len(child.value)
				if inputBytes > granteffect.MaxInputBytes {
					return kaname.ErrSourceReadLimit
				}
				var subject struct {
					ResourceType string `json:"resource_type"`
					ResourceID   string `json:"resource_id"`
					Ordinal      *int   `json:"ordinal"`
				}
				if json.Unmarshal(child.value, &subject) != nil || subject.ResourceType != key.typ || subject.ResourceID != key.id ||
					subject.Ordinal == nil || *subject.Ordinal < 0 || ordinals[*subject.Ordinal] {
					return kaname.ErrSourceUnconfirmed
				}
				ordinals[*subject.Ordinal] = true
			}
			b.Subjects, err = resourceCapturedSubjects(b, subjectRows)
			if err != nil {
				return kaname.ErrSourceUnconfirmed
			}
			recipients += len(b.Subjects)
			if recipients > granteffect.MaxEffects {
				return kaname.ErrSourceReadLimit
			}
			subjects[b.ID] = resourceSourceProposal(subjectKey, subjectRows)
			bindings = append(bindings, b)
		}
		holds.Scopes = append(holds.Scopes, resourceSourceProposal(key, rows))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	holds.Subjects = make([]resourceProposalSource, 0, len(subjects))
	for _, id := range slices.Sorted(maps.Keys(subjects)) {
		holds.Subjects = append(holds.Subjects, subjects[id])
	}
	capture.relationBindings = bindings
	capture.relationHolds = holds
	return nil
}
