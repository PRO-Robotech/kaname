// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
)

type bindingEventDrain struct {
	ReconcileEngine
	ReconcileQueue
	event        reconcile_outbox.Event
	bindingErr   error
	objectErr    error
	markErr      error
	calls        []string
	sent         bool
	bindingGone  bool
	materialized bool
}

func (f *bindingEventDrain) ReconcileBinding(_ context.Context, id domain.AccessBindingID) error {
	f.calls = append(f.calls, "binding "+string(id))
	if f.bindingErr != nil {
		return f.bindingErr
	}
	// The live binding reconciler treats a missing binding as a no-op.
	if !f.bindingGone {
		f.materialized = true
	}
	return nil
}

func (f *bindingEventDrain) ReconcileObject(_ context.Context, typ, id string) error {
	f.calls = append(f.calls, "object "+typ+":"+id)
	return f.objectErr
}

type registryRemovalDrain struct{ *bindingEventDrain }

func (f *registryRemovalDrain) ReconcileRegistryRemoval(_ context.Context, typ, id string) error {
	f.calls = append(f.calls, "remove "+typ+":"+id)
	return f.objectErr
}

func (f *registryRemovalDrain) ReconcileExternalRemoval(_ context.Context, typ, id string) error {
	f.calls = append(f.calls, "subtract "+typ+":"+id)
	return f.objectErr
}

func TestReconcileDrainRegistryRemoval(t *testing.T) {
	const full = "object registry.repositories:reg-one/team/app"
	const remove = "remove registry.repositories:reg-one/team/app"
	const subtract = "subtract vpc.network:reg-one/team/app"
	for _, tt := range []struct {
		name, eventType, objectType string
		err                         error
		missing                     bool
		calls                       []string
	}{
		{"registry delete", reconcile_outbox.EventDelete, "registry.registries", nil, false, []string{"remove registry.registries:reg-one/team/app", "sent 7"}},
		{"repository delete", reconcile_outbox.EventDelete, "registry.repositories", nil, false, []string{remove, "sent 7"}},
		{"registry upsert", reconcile_outbox.EventUpsert, "registry.repositories", nil, false, []string{full, "sent 7"}},
		{"external delete", reconcile_outbox.EventDelete, "vpc.network", nil, false, []string{subtract, "sent 7"}},
		{"external pending generation", reconcile_outbox.EventDelete, "vpc.network", kaname.ErrAccessLabelReconcilePending, false, []string{subtract, "deferred 7"}},
		{"native delete", reconcile_outbox.EventDelete, "iam.project", nil, false, []string{"object iam.project:reg-one/team/app", "sent 7"}},
		{"missing external route", reconcile_outbox.EventDelete, "vpc.network", nil, true, []string{"failed 7: " + shared.ErrExternalRemovalReconcilerAbsent.Error()}},
		{"pending generation", reconcile_outbox.EventDelete, "registry.repositories", kaname.ErrAccessLabelReconcilePending, false, []string{remove, "deferred 7"}},
		{"retry", reconcile_outbox.EventDelete, "registry.repositories", errors.New("transient error"), false, []string{remove, "failed 7: transient error"}},
		{"missing route", reconcile_outbox.EventDelete, "registry.repositories", nil, true, []string{"failed 7: " + shared.ErrRegistryRemovalReconcilerAbsent.Error()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &bindingEventDrain{
				event:     reconcile_outbox.Event{ID: 7, ObjectType: tt.objectType, ObjectID: "reg-one/team/app", EventType: tt.eventType},
				objectErr: tt.err,
			}
			var engine ReconcileEngine = &registryRemovalDrain{f}
			if tt.missing {
				engine = f
			}
			worker := NewReconcileWorker(engine, f, ReconcileWorkerConfig{})
			worker.drain(t.Context())
			if !slices.Equal(f.calls, tt.calls) {
				t.Fatalf("delivery calls = %v, want %v", f.calls, tt.calls)
			}
			if !f.sent && !tt.missing {
				f.calls, f.objectErr = nil, nil
				worker.drain(t.Context())
				if want := []string{tt.calls[0], "sent 7"}; !slices.Equal(f.calls, want) || !f.sent {
					t.Fatalf("redelivery calls = %v, sent = %t, want %v, sent = true", f.calls, f.sent, want)
				}
			}
		})
	}
}

func (f *bindingEventDrain) ClaimReconcileEvents(context.Context, int) ([]reconcile_outbox.Event, error) {
	if f.sent {
		return nil, nil
	}
	return []reconcile_outbox.Event{f.event}, nil
}

func (f *bindingEventDrain) MarkReconcileEventSent(_ context.Context, id int64) error {
	f.calls = append(f.calls, fmt.Sprintf("sent %d", id))
	if f.markErr != nil {
		return f.markErr
	}
	f.sent = true
	return nil
}

func (f *bindingEventDrain) DeferReconcileEvent(_ context.Context, id int64) error {
	f.calls = append(f.calls, fmt.Sprintf("deferred %d", id))
	return nil
}

func (f *bindingEventDrain) RecordReconcileEventFailure(_ context.Context, id int64, cause string) (int, error) {
	f.calls = append(f.calls, fmt.Sprintf("failed %d: %s", id, cause))
	return 1, nil
}

func TestReconcileDrainBindingEvent(t *testing.T) {
	temporary := errors.New("statement canceled")
	const (
		binding = "binding acb-event"
		object  = "object iam.accessBinding:acb-event"
		sent    = "sent 7"
	)
	for _, tt := range []struct {
		name        string
		eventType   string
		bindingGone bool
		bindingErr  error
		objectErr   error
		markErr     error
		calls       []string
		retry       bool
	}{
		{
			name: "upsert reconciles own membership and object", eventType: reconcile_outbox.EventUpsert,
			calls: []string{binding, object, sent},
		},
		{
			name: "temporary binding failure leaves event unsent", eventType: reconcile_outbox.EventUpsert,
			bindingErr: temporary, retry: true,
			calls: []string{binding, object, "failed 7: reconcile own binding membership: statement canceled"},
		},
		{
			name: "temporary object failure leaves event unsent", eventType: reconcile_outbox.EventUpsert,
			objectErr: temporary, retry: true,
			calls: []string{binding, object, "failed 7: statement canceled"},
		},
		{
			name: "suspended account defers both passes", eventType: reconcile_outbox.EventUpsert,
			bindingErr: fmt.Errorf("binding: %w", kaname.ErrAccountReconcileSuspended), objectErr: kaname.ErrAccountReconcileSuspended, retry: true,
			calls: []string{binding, object, "deferred 7"},
		},
		{
			name: "suspension does not hide an object error", eventType: reconcile_outbox.EventUpsert,
			bindingErr: kaname.ErrAccountReconcileSuspended, objectErr: temporary, retry: true,
			calls: []string{binding, object, "failed 7: reconcile own binding membership: " + kaname.ErrAccountReconcileSuspended.Error() + "\nstatement canceled"},
		},
		{
			name: "pending object defers event", eventType: reconcile_outbox.EventUpsert,
			objectErr: kaname.ErrAccessLabelReconcilePending, retry: true,
			calls: []string{binding, object, "deferred 7"},
		},
		{
			name: "changed binding epoch defers event", eventType: reconcile_outbox.EventUpsert,
			bindingErr: fmt.Errorf("binding stage retry exhausted: %w", kaname.ErrBindingStageEpochChanged), retry: true,
			calls: []string{binding, object, "deferred 7"},
		},
		{
			name: "pending object does not cover binding failure", eventType: reconcile_outbox.EventUpsert,
			bindingErr: temporary, objectErr: kaname.ErrAccessLabelReconcilePending, retry: true,
			calls: []string{binding, object, "failed 7: reconcile own binding membership: statement canceled\n" + kaname.ErrAccessLabelReconcilePending.Error()},
		},
		{
			name: "changed binding epoch does not cover object failure", eventType: reconcile_outbox.EventUpsert,
			bindingErr: kaname.ErrBindingStageEpochChanged, objectErr: temporary, retry: true,
			calls: []string{binding, object, "failed 7: reconcile own binding membership: " + kaname.ErrBindingStageEpochChanged.Error() + "\nstatement canceled"},
		},
		{
			name: "failed acknowledgment redelivers both passes", eventType: reconcile_outbox.EventUpsert,
			markErr: temporary, retry: true,
			calls: []string{binding, object, sent},
		},
		{
			name: "upsert delivered after deletion finishes", eventType: reconcile_outbox.EventUpsert,
			bindingGone: true, calls: []string{binding, object, sent},
		},
		{
			name: "delete reconciles the object", eventType: reconcile_outbox.EventDelete,
			bindingGone: true, calls: []string{object, sent},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &bindingEventDrain{
				event:       reconcile_outbox.Event{ID: 7, ObjectType: "iam.accessBinding", ObjectID: "acb-event", EventType: tt.eventType},
				bindingGone: tt.bindingGone, bindingErr: tt.bindingErr, objectErr: tt.objectErr, markErr: tt.markErr,
			}
			worker := NewReconcileWorker(f, f, ReconcileWorkerConfig{})
			worker.drain(t.Context())
			wantSent := !tt.retry
			if !slices.Equal(f.calls, tt.calls) || f.sent != wantSent {
				t.Fatalf("first delivery calls = %v, sent = %t, want %v, sent = %t", f.calls, f.sent, tt.calls, wantSent)
			}
			if tt.retry {
				f.calls = nil
				f.bindingErr, f.objectErr, f.markErr = nil, nil, nil
				worker.drain(t.Context())
				want := []string{binding, object, sent}
				if !slices.Equal(f.calls, want) || !f.sent {
					t.Fatalf("redelivery calls = %v, sent = %t, want %v, sent = true", f.calls, f.sent, want)
				}
			}
			wantMaterialized := !tt.bindingGone
			if f.materialized != wantMaterialized {
				t.Fatalf("membership materialized = %t, want %t", f.materialized, wantMaterialized)
			}
			f.calls = nil
			worker.drain(t.Context())
			if len(f.calls) != 0 {
				t.Fatalf("acknowledged event was redelivered: %v", f.calls)
			}
		})
	}
}
