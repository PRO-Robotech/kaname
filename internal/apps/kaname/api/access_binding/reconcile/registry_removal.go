// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package reconcile

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RegistryRemovalTxRunner holds the resource participant's GLOBAL writer before
// the mirror check and through commit. Its mirror-removal store is scoped to one
// external coordinate.
type RegistryRemovalTxRunner interface {
	WithRegistryRemovalTx(context.Context, MemberCoord, func(context.Context, RegistryRemovalStore) error) error
}

type RegistryRemovalStore interface {
	MirrorExists(context.Context) (bool, error)
	ActiveCarriers(context.Context) ([]domain.AccessBindingID, error)
	AcquireBindingLocks(context.Context, []domain.AccessBindingID) error
	LockBindingsAndRoles(context.Context, []domain.AccessBindingID) error
	DeleteActiveMembers(context.Context, []domain.AccessBindingID) error
	ForgetMemberClaims(context.Context, []domain.AccessBindingID) ([]domain.MembershipTuple, error)
	EmitTupleDelete(context.Context, []domain.MembershipTuple) error
}

// HeldExternalRemovalStore exposes the remove-only store from an existing
// object transaction already holding the resource participant's GLOBAL writer.
type HeldExternalRemovalStore interface {
	ExternalRemovalStoreFor(MemberCoord) RegistryRemovalStore
}

// ReconcileRegistryRemoval consumes a coordinate from UnregisterResource or
// mirror.delete. The event carries no incarnation. A live mirror therefore
// ends the pass before any member or ledger access.
func (r *Reconciler) ReconcileRegistryRemoval(ctx context.Context, objectType, objectID string) error {
	if !shared.IsRegistryRemovalType(objectType) || objectID == "" {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	return r.reconcileExternalRemoval(ctx, objectType, objectID, shared.ErrRegistryRemovalReconcilerAbsent)
}

// ReconcileExternalRemoval retires OLD claims of a still-absent mirror. A
// re-registered mirror makes an unversioned queue event a no-op.
func (r *Reconciler) ReconcileExternalRemoval(ctx context.Context, objectType, objectID string) error {
	if !shared.IsExternalRemovalType(objectType) || objectID == "" {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	return r.reconcileExternalRemoval(ctx, objectType, objectID, shared.ErrExternalRemovalReconcilerAbsent)
}

func (r *Reconciler) reconcileExternalRemoval(ctx context.Context, objectType, objectID string, unavailable error) error {
	if r.objectConfigured {
		if r.objectObjects == nil {
			return unavailable
		}
		return r.objectObjects.reconcileExternalRemoval(ctx, objectType, objectID, unavailable)
	}
	if r.objectDecisions != nil {
		// FULL must implement the closed removal route and preserve the
		// protected-label generation in its signed decision.
		return r.runObjectDecision(ctx, objectType, objectID, ObjectDecisionRegistryRemoval, nil)
	}
	tx, ok := r.tx.(RegistryRemovalTxRunner)
	if !ok {
		return unavailable
	}
	coord := MemberCoord{ObjectType: objectType, ObjectID: objectID}
	return tx.WithRegistryRemovalTx(ctx, coord, reconcileRegistryRemoval)
}

func reconcileRegistryRemoval(ctx context.Context, s RegistryRemovalStore) error {
	live, err := s.MirrorExists(ctx)
	if err != nil {
		return fmt.Errorf("check removal mirror: %w", err)
	}
	if live {
		return nil
	}
	carriers, err := s.ActiveCarriers(ctx)
	if err != nil {
		return fmt.Errorf("find active removal carriers: %w", err)
	}
	if len(carriers) == 0 {
		return nil
	}
	carriers = dedupSortBindingIDs(carriers)
	if err := s.AcquireBindingLocks(ctx, carriers); err != nil {
		return err
	}
	if err := s.LockBindingsAndRoles(ctx, carriers); err != nil {
		return err
	}
	if err := s.DeleteActiveMembers(ctx, carriers); err != nil {
		return fmt.Errorf("delete active mirror members: %w", err)
	}
	tuples, err := s.ForgetMemberClaims(ctx, carriers)
	if err != nil {
		return fmt.Errorf("forget mirror member claims: %w", err)
	}
	if len(tuples) == 0 {
		return nil
	}
	// The journal fold preserves a fact still held by another claim. Every
	// claim retired by this pass is removed before the fold runs.
	return s.EmitTupleDelete(ctx, tuples)
}
