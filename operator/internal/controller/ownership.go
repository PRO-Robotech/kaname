// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	instanceLabel        = "install.kaname.cloud/instance"
	retainedByAnnotation = "install.kaname.cloud/retained-by"
	fieldManager         = client.FieldOwner("kaname-installation-operator")
)

var errResourceConflict = errors.New("resource has another owner")

func owns(i *KanameInstallation, object client.Object, retained bool) bool {
	if retained {
		return object.GetAnnotations()[retainedByAnnotation] == string(i.UID) && len(object.GetOwnerReferences()) == 0
	}
	return metav1.IsControlledBy(object, i)
}

func (r *Reconciler) ensure(ctx context.Context, i *KanameInstallation, desired client.Object, retained bool) error {
	return r.ensureWithCurrent(ctx, i, desired, retained, ensureHooks{})
}

type ensureHooks struct {
	create       func() error
	prepareApply func(*unstructured.Unstructured) error
}

func (r *Reconciler) ensureWithCurrent(ctx context.Context, i *KanameInstallation, desired client.Object, retained bool, hooks ensureHooks) error {
	key := client.ObjectKeyFromObject(desired)
	if key.Namespace != i.Namespace || !strings.HasPrefix(key.Name, i.Name+"-") {
		return fmt.Errorf("resource %s is outside the installation name or namespace", key)
	}
	labels := desired.GetLabels()
	if labels == nil {
		labels = make(map[string]string)
	}
	labels[instanceLabel] = string(i.UID)
	desired.SetLabels(labels)
	if retained {
		annotations := desired.GetAnnotations()
		if annotations == nil {
			annotations = make(map[string]string)
		}
		annotations[retainedByAnnotation] = string(i.UID)
		desired.SetAnnotations(annotations)
	} else {
		ref := metav1.NewControllerRef(i, groupVersion.WithKind("KanameInstallation"))
		ref.BlockOwnerDeletion = nil
		desired.SetOwnerReferences([]metav1.OwnerReference{*ref})
	}

	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(desired.GetObjectKind().GroupVersionKind())
	if err := r.Reader.Get(ctx, key, current); err != nil {
		if apierrors.IsNotFound(err) && desired.GetResourceVersion() == "" {
			if hooks.create != nil {
				return hooks.create()
			}
			return r.Create(ctx, desired, fieldManager)
		}
		return err
	}
	if !owns(i, current, retained) {
		return fmt.Errorf("%s %s: %w", current.GetKind(), current.GetName(), errResourceConflict)
	}
	if !current.GetDeletionTimestamp().IsZero() {
		return errors.New("resource is being deleted")
	}
	if expected := desired.GetResourceVersion(); expected != "" {
		// An approval may only modify the object that was read before verifying
		// the Pods. A regular apply patch can create an object that disappeared.
		if desired.GetUID() != current.GetUID() {
			return fmt.Errorf("%s %s: %w", current.GetKind(), current.GetName(), errResourceConflict)
		}
		data, err := json.Marshal(desired)
		if err != nil {
			return err
		}
		return r.Patch(ctx, desired, client.RawPatch(types.StrategicMergePatchType, data), fieldManager)
	}

	// Transfer the Update fields recorded by the race-safe first Create to the
	// apply manager. This lets later revisions remove optional owned fields.
	manager := string(fieldManager)
	patch, err := csaupgrade.UpgradeManagedFieldsPatch(current, sets.New(manager), manager)
	if err != nil {
		return err
	}
	if len(patch) != 0 {
		if err := r.Patch(ctx, current, client.RawPatch(types.JSONPatchType, patch)); err != nil {
			return err
		}
	}
	if hooks.prepareApply != nil {
		if err := hooks.prepareApply(current); err != nil {
			return err
		}
	}
	desired.SetResourceVersion(current.GetResourceVersion())
	data, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	return r.Patch(ctx, desired, client.RawPatch(types.ApplyPatchType, data), fieldManager, client.ForceOwnership)
}

func inventoryKey(item InventoryItem) string {
	return item.APIVersion + "/" + item.Kind + "/" + item.Name
}

func inventoryItem(object client.Object) InventoryItem {
	gvk := object.GetObjectKind().GroupVersionKind()
	return InventoryItem{APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind, Name: object.GetName(), UID: string(object.GetUID())}
}

// deleteInventory returns true when there is no longer an object owned by this
// installation at the recorded coordinates. A new object may reuse the name.
func (r *Reconciler) deleteInventory(ctx context.Context, i *KanameInstallation, item InventoryItem) (bool, error) {
	gv, err := schema.ParseGroupVersion(item.APIVersion)
	if err != nil {
		return false, err
	}
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(gv.WithKind(item.Kind))
	key := client.ObjectKey{Namespace: i.Namespace, Name: item.Name}
	if err := r.Reader.Get(ctx, key, current); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return true, nil
		}
		return false, err
	}
	if !metav1.IsControlledBy(current, i) || (item.UID != "" && string(current.GetUID()) != item.UID) {
		return true, nil
	}
	if !current.GetDeletionTimestamp().IsZero() {
		return false, nil
	}
	uid, revision := current.GetUID(), current.GetResourceVersion()
	options := []client.DeleteOption{client.Preconditions{UID: &uid, ResourceVersion: &revision}}
	if item.APIVersion == "batch/v1" && item.Kind == "Job" {
		options = append(options, client.PropagationPolicy(metav1.DeletePropagationForeground))
	}
	err = r.Delete(ctx, current, options...)
	return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
}
