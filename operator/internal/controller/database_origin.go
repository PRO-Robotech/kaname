// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const cnpgCreationAnnotation = "install.kaname.cloud/postgres-creation"

func (s *installationRun) createCNPGCluster(ctx context.Context, desired *unstructured.Unstructured) error {
	provisioningID := string(uuid.NewUUID())
	sql, err := dborigin.ProvisionedSQL(string(s.i.UID), provisioningID)
	if err != nil {
		return err
	}
	if err := unstructured.SetNestedStringSlice(desired.Object, []string{sql}, "spec", "bootstrap", "initdb", "postInitApplicationSQL"); err != nil {
		return err
	}
	if err := s.Create(ctx, desired, fieldManager); err != nil {
		// A later Get cannot distinguish a lost Create response from a copy.
		return err
	}
	uid := desired.GetUID()
	if !matchesCNPGCreation(s.i, uid, desired, sql) {
		return nil
	}
	bootstrap, _, _ := unstructured.NestedFieldNoCopy(desired.Object, "spec", "bootstrap")
	key := client.ObjectKeyFromObject(desired)
	evidence := string(uid) + "/" + provisioningID
	current := desired.DeepCopy()
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if current == nil {
			observed := &unstructured.Unstructured{}
			observed.SetGroupVersionKind(desired.GroupVersionKind())
			if err := s.Reader.Get(ctx, key, observed); err != nil {
				return client.IgnoreNotFound(err)
			}
			current = observed
		}
		currentBootstrap, _, _ := unstructured.NestedFieldNoCopy(current.Object, "spec", "bootstrap")
		if !matchesCNPGCreation(s.i, uid, current, sql) || !reflect.DeepEqual(bootstrap, currentBootstrap) {
			return nil
		}
		if _, recorded := current.GetAnnotations()[cnpgCreationAnnotation]; recorded {
			return nil
		}
		data, err := json.Marshal(map[string]any{"metadata": map[string]any{
			"uid":             uid,
			"resourceVersion": current.GetResourceVersion(),
			"annotations":     map[string]string{cnpgCreationAnnotation: evidence},
		}})
		if err != nil {
			return err
		}
		err = s.Patch(ctx, current, client.RawPatch(types.MergePatchType, data), fieldManager)
		current = nil
		return client.IgnoreNotFound(err)
	})
}

func cnpgCreationID(i *KanameInstallation, uid types.UID, cluster *unstructured.Unstructured) string {
	boundUID, provisioningID, ok := strings.Cut(cluster.GetAnnotations()[cnpgCreationAnnotation], "/")
	if !ok || boundUID != string(uid) {
		return ""
	}
	sql, err := dborigin.ProvisionedSQL(string(i.UID), provisioningID)
	if err != nil || !matchesCNPGCreation(i, uid, cluster, sql) {
		return ""
	}
	return provisioningID
}

func matchesCNPGCreation(i *KanameInstallation, uid types.UID, cluster *unstructured.Unstructured, sql string) bool {
	pg := i.Spec.Postgres
	if pg.Provider != "CloudNativePG" || pg.CloudNativePG == nil || pg.CloudNativePG.Cluster == nil || pg.CloudNativePG.ClusterRef != nil ||
		i.UID == "" || uid == "" || cluster.GetUID() != uid || cluster.GetResourceVersion() == "" ||
		cluster.GroupVersionKind() != cnpgGroupVersion.WithKind("Cluster") || cluster.GetNamespace() != i.Namespace || cluster.GetName() != i.Name+"-pg" ||
		!cluster.GetDeletionTimestamp().IsZero() || !owns(i, cluster, true) {
		return false
	}
	for _, path := range [][]string{{"replica"}, {"storage", "pvcTemplate"}, {"walStorage", "pvcTemplate"}} {
		if _, found, err := unstructured.NestedFieldNoCopy(cluster.Object, append([]string{"spec"}, path...)...); found || err != nil {
			return false
		}
	}
	bootstrap, _, err := unstructured.NestedMap(cluster.Object, "spec", "bootstrap")
	if err != nil || len(bootstrap) != 1 {
		return false
	}
	initdb, ok := bootstrap["initdb"].(map[string]any)
	if !ok {
		return false
	}
	// The CNPG webhook supplies these defaults. Require our exact initdb
	// definition, including the full SQL, for all other fields.
	for key, defaultValue := range map[string]string{"encoding": "UTF8", "localeCollate": "C", "localeCType": "C"} {
		if initdb[key] == defaultValue {
			delete(initdb, key)
		}
	}
	return reflect.DeepEqual(initdb, map[string]any{
		"database":               pg.Database,
		"owner":                  pg.Roles.Migrator,
		"postInitApplicationSQL": []any{sql},
	})
}
