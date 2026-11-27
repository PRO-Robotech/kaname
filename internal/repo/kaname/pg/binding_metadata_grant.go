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
	"github.com/jackc/pgx/v5"
)

// Привязка здесь выступает объектом правил других привязок. Её якорь
// определяет расположение объекта, а её собственные получатели не определяют
// получателей прав от изменения меток.
func (p *GrantPolicyWriters) captureBindingMetadataGrant(ctx context.Context, tx pgx.Tx, b domain.AccessBinding, request kaname.BindingMetadataDecision) (*metadataGrantCapture, error) {
	next, nextAccess := b.Labels, b.AccessLabels
	if request.ApplyLabels {
		next = request.Labels
	}
	if request.ApplyAccessLabels {
		nextAccess = request.AccessLabels
	}
	if b.Scope.ValidateAgainst(string(b.ResourceType), b.ResourceID) != nil || next.Validate() != nil || nextAccess.Validate() != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	lifetime, err := newResourceAttemptLifetime(tx.Conn(), p.bundle)
	if err != nil {
		return nil, err
	}
	source, err := newResourceSourceCapture(tx, preparedAdministrativeReadBudget(ctx), lifetime)
	if err != nil {
		return nil, err
	}
	parents, err := newResourceParentCapture(tx, source)
	if err != nil {
		return nil, err
	}
	root := domain.ResourceRef{Type: "iam.accessBinding", ID: string(b.ID)}
	object, exists, err := parents.captureObjectProjection(ctx, root.Type, root.ID)
	if err != nil {
		return nil, err
	}
	if !exists || (b.Scope != domain.ScopeCluster && len(object.ParentAccountIDs) != 1) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if request.ApplyAccessLabels {
		switch b.Scope {
		case domain.ScopeCluster:
			if object.ParentProjectID != "" || len(object.ParentAccountIDs) != 0 {
				return nil, kaname.ErrSourceUnconfirmed
			}
		case domain.ScopeAccount:
			if object.ParentProjectID != "" || object.ParentAccountIDs[0] != b.ResourceID {
				return nil, kaname.ErrSourceUnconfirmed
			}
		case domain.ScopeProject:
			if object.ParentProjectID != b.ResourceID {
				return nil, kaname.ErrSourceUnconfirmed
			}
		}
	}
	for _, id := range object.ParentAccountIDs {
		if err := parents.captureAccount(ctx, id); err != nil {
			return nil, err
		}
	}
	result := &metadataGrantCapture{
		root: root, source: source, accounts: object.ParentAccountIDs,
		before: granteffect.MetadataObject{Type: "iam_access_binding", ID: root.ID, Labels: b.Labels, AccessLabels: b.AccessLabels},
	}
	result.after = result.before
	result.after.Labels, result.after.AccessLabels = next, nextAccess
	result.epoch, err = readMetadataBindingEpoch(ctx, tx, source.budget, result.accounts)
	if err != nil {
		return nil, err
	}
	if maps.Equal(b.Labels, next) && maps.Equal(b.AccessLabels, nextAccess) {
		// Даже no-op проверяет версию OLD после ожидания замка: другая
		// транзакция могла превратить тот же запрос в расширение.
		return result, source.seal()
	}
	if next == nil {
		next = domain.Labels{}
	}
	if nextAccess == nil {
		nextAccess = domain.Labels{}
	}
	projected, err := json.Marshal(resourceMetadataProjection{Labels: next, AccessLabels: nextAccess})
	if err != nil {
		return nil, err
	}
	if request.ApplyAccessLabels && !maps.Equal(b.AccessLabels, nextAccess) {
		result.retained, err = captureMetadataRetainedRR(ctx, parents, root, string(projected))
		if err != nil {
			return nil, err
		}
	}
	return result.collectCandidates(ctx, parents, string(projected))
}

func (g *metadataGrantCapture) addBindingGrantQuestions(request *policyWriteRequest) error {
	if g.retained != nil {
		if err := g.retained.extendRequest(request); err != nil {
			return err
		}
	}
	request.readRoles = append(request.readRoles, g.roles...)
	slices.Sort(request.readRoles)
	request.readRoles = slices.Compact(request.readRoles)
	for _, seen := range g.bindings {
		if seen.Changes {
			if err := request.nativeQuestions.bindingRole(request.actor, seen.Binding.Scope, seen.Binding.Role); err != nil {
				return err
			}
		}
	}
	return nil
}
