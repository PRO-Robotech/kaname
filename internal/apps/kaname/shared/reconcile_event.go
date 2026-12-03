// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// reconcile_event.go — app-layer reconcile-event type literals.
//
// The γ reconciler-worker drains kaname.resource_reconcile_outbox and re-evaluates
// the bindings that reference the changed object. External mirror deletions use
// the remove-only pass. An IAM-OWN
// resource CHANGE (label-update OR a brand-new resource that must forward-materialize
// under an owner `*.*` binding, rbac-contract-a-fix) re-uses the SAME "mirror.upsert"
// literal the β mirror-change path uses — there is no separate "created" type.
//
// These literals are kept in lockstep with repo/kaname/pg/reconcile_outbox.Event*
// (the drainer reads the same strings) but declared HERE so the use-case layer does
// not import the pg adapter package (Clean Architecture dependency rule — the same
// reason internal_iam.register_resource.go inlines them).
const (
	// ReconcileEventUpsert — an object appeared or changed (mirror upsert / iam-native
	// Create / label update). Drives a forward re-evaluation of matching bindings.
	ReconcileEventUpsert = "mirror.upsert"
	// ReconcileEventDelete — an object was removed (mirror delete). Drives eager-revoke
	// of any materialized member referencing it.
	ReconcileEventDelete = "mirror.delete"
)

// IsRegistryRemovalType identifies the two canonical Registry mirror types.
func IsRegistryRemovalType(objectType string) bool {
	return objectType == "registry.registries" || objectType == "registry.repositories"
}

var ErrRegistryRemovalReconcilerAbsent = errors.New("the Registry removal reconciler is absent")

// RegistryRemovalReconciler processes a Registry mirror deletion after commit.
type RegistryRemovalReconciler interface {
	ReconcileRegistryRemoval(ctx context.Context, objectType, objectID string) error
}

// IsExternalRemovalType recognizes an external mirror coordinate. The writer
// resolves the exact catalog identity before applying signed effects.
func IsExternalRemovalType(objectType string) bool {
	module, resource, dotted := strings.Cut(objectType, ".")
	return dotted && module != "" && resource != "" && !strings.Contains(resource, ".") &&
		domain.FeedSourceForType(objectType) == domain.FeedMirror
}

var ErrExternalRemovalReconcilerAbsent = errors.New("external removal reconciler is absent")

type ExternalRemovalReconciler interface {
	ReconcileExternalRemoval(ctx context.Context, objectType, objectID string) error
}
