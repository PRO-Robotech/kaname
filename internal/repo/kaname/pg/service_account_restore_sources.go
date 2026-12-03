// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type serviceAccountRestoreSnapshot struct {
	target       domain.Subject
	cutoff       time.Time
	population   grantsource.RestorePopulation
	owned        restoreRegistrationOwners
	delegated    serviceAccountRestoreDelegations
	materialized serviceAccountRestoreMaterialized
	projected    map[domain.RoleID]restoreRoleProjection
}

type serviceAccountRestoreReader struct {
	readTx
	budget *relverdict.AdministrativeReadBudget
}

func (r serviceAccountRestoreReader) BindingCapabilityVersions(ctx context.Context, ids []domain.AccessBindingID) (map[domain.AccessBindingID]int, error) {
	return readBindingCapabilityVersions(ctx, r.tx, ids)
}

func (r serviceAccountRestoreReader) ChargeSourceRead(cost kaname.SourceReadCost) error {
	return chargeNativePolicyBudget(r.budget, cost.Rows, cost.Reads)
}

func discoverServiceAccountRestore(ctx context.Context, tx pgx.Tx, id string, actor domain.Subject, bundle *granteffect.Bundle, q *nativePolicyQuestions, budget *relverdict.AdministrativeReadBudget) (*serviceAccountRestoreSnapshot, error) {
	out := &serviceAccountRestoreSnapshot{target: domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)}}
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&out.cutoff); err != nil {
		return nil, err
	}
	var err error
	reader := &serviceAccountRestoreReader{readTx: readTx{tx: tx}, budget: budget}
	out.population, err = grantsource.CaptureServiceAccountRestorePopulation(ctx, reader, out.target, out.cutoff)
	if err != nil {
		return nil, err
	}
	for _, source := range out.population.Bindings {
		b := source.Binding
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		if source.Role != nil {
			err = q.bindingRole(actor, scope, *source.Role)
		} else if err = q.scopeAdmin(actor, scope); err == nil {
			err = q.createBinding(actor, scope)
		}
		if err != nil {
			return nil, err
		}
	}
	// Discovery does not endorse access. The held writer must repeat these
	// exact reads and prove it covers each reported account.
	out.owned, err = readRestoreRegistrationOwners(ctx, tx, bundle, out.target, budget, func(domain.AccountID) error { return nil })
	if err != nil {
		return nil, err
	}
	if err = out.owned.declare(actor, q); err != nil {
		return nil, err
	}
	out.delegated, err = captureServiceAccountRestoreDelegations(ctx, tx, out.target, budget)
	if err != nil {
		return nil, err
	}
	if err = out.delegated.predeclare(actor, q); err != nil {
		return nil, err
	}
	out.materialized, err = captureServiceAccountRestoreMaterialized(ctx, tx, out.target, out.population.Groups, budget)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *serviceAccountRestoreSnapshot) addScope(ctx context.Context, tx pgx.Tx, plan *policyPlan) error {
	subjects := []string{subjectPolicyKey(s.target)}
	for _, group := range s.population.Groups {
		if !nativeQuestionToken(string(group.ID)) || !nativeQuestionToken(string(group.AccountID)) {
			return kaname.ErrCanonicalSourceInvalid
		}
		// A group without any carriers is part of the held negative answer.
		key := "group:" + string(group.ID)
		plan.add(string(group.AccountID), key, false)
		subjects = append(subjects, key)
	}
	slices.Sort(subjects)
	s.owned.addScope(plan)
	s.delegated.addScope(plan)
	s.materialized.addScope(plan)
	return plan.scan(ctx, tx, policyActorSources, subjects, string(s.target.Type), string(s.target.ID))
}

func (s *serviceAccountRestoreSnapshot) recheck(ctx context.Context, w *authorityWriteTx, bundle *granteffect.Bundle, budget *relverdict.AdministrativeReadBudget) error {
	reader := &serviceAccountRestoreReader{readTx: readTx{tx: w.tx}, budget: budget}
	actual, err := grantsource.CaptureServiceAccountRestorePopulation(ctx, reader, s.target, s.cutoff)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(s.population, actual) {
		return kaname.ErrAuthorityClassificationChanged
	}
	if err = s.owned.recheck(ctx, w, bundle, s.target, budget); err != nil {
		return err
	}
	if err = s.delegated.recheck(ctx, w.tx, s.target, budget); err != nil {
		return err
	}
	return s.materialized.recheck(ctx, w, s.target, s.population.Groups, budget)
}

// Role projections may wait for DDL. Issue captures them under the GLOBAL fence
// before its final clock, then applies expiry to the held results at decision time.
func (s *serviceAccountRestoreSnapshot) captureProjections(ctx context.Context, w *semanticAuthorityWriteTx) error {
	var err error
	s.projected, err = captureRestoreProjections(ctx, w, s.population.Bindings, w.fence.decisionAt)
	return err
}

type restoreRoleProjection struct {
	checkpoint granteffect.ProjectionCheckpoint
	err        error
}

func captureRestoreProjections(ctx context.Context, w *semanticAuthorityWriteTx, bindings []grantsource.BindingSource,
	at time.Time,
) (map[domain.RoleID]restoreRoleProjection, error) {
	projected := make(map[domain.RoleID]restoreRoleProjection)
	for _, source := range bindings {
		b := source.Binding
		if _, seen := projected[b.RoleID]; seen || source.Role == nil || (b.ExpiresAt != nil && !b.ExpiresAt.After(at)) {
			continue
		}
		checkpoint, cost, err := w.RoleProjectionCheckpoint(ctx, b.RoleID)
		if chargeErr := w.ChargeSourceRead(cost); chargeErr != nil {
			return nil, chargeErr
		}
		if err != nil && !errors.Is(err, kaname.ErrSourceUnconfirmed) {
			return nil, err
		}
		if err == nil {
			expected, projectionErr := w.bundle.Projection(*source.Role)
			if projectionErr != nil || checkpoint != expected.Checkpoint {
				err = kaname.ErrSourceUnconfirmed
			}
		}
		projected[b.RoleID] = restoreRoleProjection{checkpoint, err}
	}
	return projected, ctx.Err()
}

func (s *serviceAccountRestoreSnapshot) verifyProjections(ctx context.Context, w *semanticAuthorityWriteTx) error {
	if s.projected == nil {
		if err := s.captureProjections(ctx, w); err != nil {
			return err
		}
	}
	for _, source := range s.population.Bindings {
		b := source.Binding
		if source.Role == nil || (b.ExpiresAt != nil && !b.ExpiresAt.After(w.fence.decisionAt)) {
			continue
		}
		projection, checked := s.projected[b.RoleID]
		if !checked {
			return kaname.ErrSourceUnconfirmed
		}
		if projection.err != nil {
			return projection.err
		}
	}
	return ctx.Err()
}
