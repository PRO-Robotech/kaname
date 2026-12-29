// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var cnpgGroupVersion = schema.GroupVersion{Group: "postgresql.cnpg.io", Version: "v1"}

// Kaname's migration suite is qualified on PostgreSQL 16 independently of the
// changing default major in the CloudNativePG controller.
const defaultCNPGImage = "ghcr.io/cloudnative-pg/postgresql:16.16-202612210809-system-bookworm@sha256:742ef4be065a668cf7a4d366de59c63880b4ee56d7ebbc6551d4796b2a891561"

// Keep the workload and the managed database plan on the same capacity model.
// The application independently checks the live ceiling (including all actual
// reserved slots) at startup, also for external and referenced databases.
const (
	runtimePoolSize         = 10
	roleWriterPoolSize      = 3
	subscriptionStreams     = 4
	backgroundListeners     = 2
	apiMaxSurge             = 1
	defaultSuperuserReserve = 3
)

func minimumManagedConnections(replicas int32) int64 {
	const perPod = runtimePoolSize + roleWriterPoolSize + subscriptionStreams + backgroundListeners
	return (int64(replicas)+apiMaxSurge)*perPod + defaultSuperuserReserve
}

type databasePlan struct {
	Cluster        *unstructured.Unstructured
	Roles          []*unstructured.Unstructured
	DatabaseObject *unstructured.Unstructured
	ClusterName    string
	ClusterUID     string
	CreationID     string
	Host           string
	Port           int32
	Database       string
	Runtime        CredentialSource
	Migrator       CredentialSource
	RoleWriter     CredentialSource
	RuntimeRole    string
	RoleWriterRole string
}

// The identity comes from outside PGDATA. A new primary of the same CNPG
// Cluster must retain it. A new Cluster under the old name must not.
func (p databasePlan) writerBinding(i *KanameInstallation) string {
	if i.UID == "" || p.Host == "" || p.Port <= 0 || p.Database == "" {
		return ""
	}
	var lineage string
	switch i.Spec.Postgres.Provider {
	case "CloudNativePG":
		if p.ClusterUID == "" {
			return ""
		}
		lineage = p.ClusterUID
	case "External":
		// The writer owner changes this reference on a restore behind
		// an unchanged endpoint. Ordinary failover keeps it stable.
		lineage = i.Annotations["install.kaname.cloud/postgres-lineage"]
	default:
		return ""
	}
	if i.Spec.AuthorityProtocol.Mode == AuthorityProtocolFull {
		return fullHash("operation-writer/v1", i.UID, i.Spec.Postgres.Provider, p.Host, p.Port, p.Database, lineage, AuthorityProtocolFull)
	}
	// Preserve the writer attachment recorded for existing Gen1 installations.
	return fullHash("operation-writer/v1", i.UID, i.Spec.Postgres.Provider, p.Host, p.Port, p.Database, lineage)
}

func planDatabase(i *KanameInstallation, bundleSecret, serverSecret, replicationSecret string) (databasePlan, error) {
	capacity := i.replicaCapacity()
	if capacity < i.replicas() {
		return databasePlan{}, fmt.Errorf("maxReplicas=%d must be at least replicas=%d", capacity, i.replicas())
	}
	pg := i.Spec.Postgres
	plan := databasePlan{Port: 5432, Database: pg.Database}
	switch pg.Provider {
	case "External":
		if pg.Endpoint == nil {
			return databasePlan{}, errors.New("external PostgreSQL requires an endpoint")
		}
		plan.Host = pg.Endpoint.Host
		if pg.Endpoint.Port != 0 {
			plan.Port = pg.Endpoint.Port
		}
		plan.Runtime = pg.Credentials.Runtime
		plan.Migrator = pg.Credentials.Migrator
		plan.RoleWriter = pg.Credentials.RoleWriter
		return plan, nil
	case "CloudNativePG":
		if pg.CloudNativePG == nil || (pg.CloudNativePG.Cluster == nil) == (pg.CloudNativePG.ClusterRef == nil) {
			return databasePlan{}, errors.New("CloudNativePG requires exactly one of cluster or clusterRef")
		}
	default:
		return databasePlan{}, errors.New("unsupported PostgreSQL provider")
	}

	plan.RuntimeRole = pg.Roles.Runtime
	plan.RoleWriterRole = pg.Roles.RoleWriter
	migratorRole := pg.Roles.Migrator
	runtimeObject := i.Name + "-pg-runtime"
	migratorObject := i.Name + "-pg-migrator"
	roleWriterObject := i.Name + "-pg-role-writer"
	runtimeSecret := runtimeObject + "-password"
	migratorSecret := migratorObject + "-password"
	roleWriterSecret := roleWriterObject + "-password"
	if ref := pg.CloudNativePG.ClusterRef; ref != nil {
		if ref.Namespace != "" && ref.Namespace != i.Namespace {
			return databasePlan{}, errors.New("CloudNativePG clusterRef must be in the installation namespace")
		}
		plan.ClusterName = ref.Name
	} else {
		limit := pg.CloudNativePG.Cluster.PostgreSQL.MaxConnections
		if need := minimumManagedConnections(capacity); limit != 0 && int64(limit) < need {
			return databasePlan{}, fmt.Errorf("managed PostgreSQL maxConnections=%d must be at least %d for %d replicas including rollout and reserved slots", limit, need, capacity)
		}
		plan.ClusterName = i.Name + "-pg"
		plan.Cluster = newCNPGCluster(i, plan.ClusterName, bundleSecret, serverSecret, replicationSecret)
	}
	plan.Host = plan.ClusterName + "-rw." + i.Namespace + ".svc"

	// initdb and the DatabaseRole controllers use different Secrets for their
	// password reconciliation. Keep initdb's owner on the Cluster's app Secret.
	migratorRolePassword := migratorSecret
	if plan.Cluster != nil {
		migratorSecret = plan.ClusterName + "-app"
		migratorRolePassword = ""
	}
	plan.Runtime = databaseSecret(runtimeSecret)
	plan.Migrator = databaseSecret(migratorSecret)
	plan.RoleWriter = databaseSecret(roleWriterSecret)
	plan.Roles = []*unstructured.Unstructured{
		newCNPGRole(i, migratorObject, plan.ClusterName, migratorRole, migratorRolePassword),
		newCNPGRole(i, runtimeObject, plan.ClusterName, plan.RuntimeRole, runtimeSecret),
		newCNPGRole(i, roleWriterObject, plan.ClusterName, plan.RoleWriterRole, roleWriterSecret),
	}
	plan.DatabaseObject = newCNPGDatabase(i, plan.ClusterName)
	return plan, nil
}

func databaseSecret(name string) CredentialSource {
	return CredentialSource{Source: CredentialReference{Secret: &ObjectReference{Kind: "Secret", Name: name}}}
}

func newCNPGCluster(i *KanameInstallation, name, bundleSecret, serverSecret, replicationSecret string) *unstructured.Unstructured {
	pg := i.Spec.Postgres
	cluster := pg.CloudNativePG.Cluster
	instances := cluster.Instances
	if instances == 0 {
		instances = 1
	}
	storage := map[string]any{"size": cluster.Storage.Size}
	if cluster.Storage.StorageClass != "" {
		storage["storageClass"] = cluster.Storage.StorageClass
	}
	postgresql := map[string]any{
		"pg_hba": []any{"hostnossl all all all reject"},
	}
	// Size once for planned peak capacity. A change to max_connections can
	// restart PostgreSQL, so scaling Kaname must never tune it implicitly.
	if limit := cluster.PostgreSQL.MaxConnections; limit != 0 {
		postgresql["parameters"] = map[string]any{"max_connections": strconv.FormatInt(int64(limit), 10)}
	}
	if sync := cluster.PostgreSQL.Synchronous; sync != nil {
		synchronous := map[string]any{"method": sync.Method, "number": int64(sync.Number)}
		if sync.DataDurability != "" {
			synchronous["dataDurability"] = sync.DataDurability
		}
		postgresql["synchronous"] = synchronous
	}
	spec := map[string]any{
		"instances":             int64(instances),
		"enableSuperuserAccess": false,
		"storage":               storage,
		"postgresql":            postgresql,
		"bootstrap": map[string]any{"initdb": map[string]any{
			"database": pg.Database,
			"owner":    pg.Roles.Migrator,
		}},
	}
	if cluster.ImageName != "" {
		spec["imageName"] = cluster.ImageName
	} else {
		spec["imageName"] = defaultCNPGImage
	}
	if instances > 1 {
		spec["affinity"] = map[string]any{
			"enablePodAntiAffinity": true,
			"podAntiAffinityType":   "required",
			"topologyKey":           "kubernetes.io/hostname",
		}
	}
	certificates := map[string]any{}
	if serverSecret != "" {
		certificates["serverCASecret"] = bundleSecret
		certificates["serverTLSSecret"] = serverSecret
	}
	if replicationSecret != "" {
		certificates["clientCASecret"] = bundleSecret
		certificates["replicationTLSSecret"] = replicationSecret
	}
	if len(certificates) > 0 {
		spec["certificates"] = certificates
	}
	return newCNPGObject(i, "Cluster", name, spec)
}

func (s *installationRun) ensureCNPGCluster(ctx context.Context, desired *unstructured.Unstructured) error {
	return s.ensureWithCurrent(ctx, s.i, desired, true, ensureHooks{
		create: func() error { return s.createCNPGCluster(ctx, desired) },
		prepareApply: func(current *unstructured.Unstructured) error {
			desired.SetUID(current.GetUID())
			if evidence, exists := current.GetAnnotations()[cnpgCreationAnnotation]; exists {
				annotations := desired.GetAnnotations()
				annotations[cnpgCreationAnnotation] = evidence
				desired.SetAnnotations(annotations)
			}
			// Bootstrap belongs to first creation. Preserve the live spec for a
			// retained Cluster, including one created before any origin record.
			bootstrap, exists, err := unstructured.NestedFieldNoCopy(current.Object, "spec", "bootstrap")
			if err != nil {
				return err
			}
			if !exists {
				unstructured.RemoveNestedField(desired.Object, "spec", "bootstrap")
				return nil
			}
			return unstructured.SetNestedField(desired.Object, bootstrap, "spec", "bootstrap")
		},
	})
}

func newCNPGRole(i *KanameInstallation, name, cluster, role, passwordSecret string) *unstructured.Unstructured {
	spec := map[string]any{
		"cluster":                   map[string]any{"name": cluster},
		"name":                      role,
		"login":                     true,
		"inherit":                   false,
		"superuser":                 false,
		"createdb":                  false,
		"createrole":                false,
		"replication":               false,
		"bypassrls":                 false,
		"databaseRoleReclaimPolicy": "retain",
	}
	if passwordSecret != "" {
		spec["password"] = map[string]any{"mode": "generate", "secret": passwordSecret}
	}
	return newCNPGObject(i, "DatabaseRole", name, spec)
}

func newCNPGDatabase(i *KanameInstallation, cluster string) *unstructured.Unstructured {
	pg := i.Spec.Postgres
	public := map[string]any{"name": "public", "type": "revoke"}
	runtime := map[string]any{"name": pg.Roles.Runtime, "type": "revoke"}
	roleWriter := map[string]any{"name": pg.Roles.RoleWriter, "type": "revoke"}
	return newCNPGObject(i, "Database", i.Name+"-pg", map[string]any{
		"cluster":               map[string]any{"name": cluster},
		"name":                  pg.Database,
		"owner":                 pg.Roles.Migrator,
		"databaseReclaimPolicy": "retain",
		"permissions": map[string]any{
			"connect": []any{
				map[string]any{"name": pg.Roles.Runtime, "type": "grant"},
				map[string]any{"name": pg.Roles.RoleWriter, "type": "grant"},
				public,
			},
			"create": []any{public, runtime, roleWriter},
			// Gen1 uses transaction-local staging tables under both logins.
			"temporary": []any{
				map[string]any{"name": pg.Roles.Runtime, "type": "grant"},
				map[string]any{"name": pg.Roles.RoleWriter, "type": "grant"},
				public,
			},
		},
		"schemas": []any{map[string]any{
			// The initial Goose migration creates the kaname schema. The
			// owner must already be able to create its version table in public.
			"name":  "public",
			"owner": pg.Roles.Migrator,
			"permissions": map[string]any{
				"create": []any{public, runtime, roleWriter},
				"usage":  []any{map[string]any{"name": pg.Roles.Runtime, "type": "grant"}},
			},
		}},
	})
}

func newCNPGObject(i *KanameInstallation, kind, name string, spec map[string]any) *unstructured.Unstructured {
	object := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	object.SetGroupVersionKind(cnpgGroupVersion.WithKind(kind))
	object.SetName(name)
	object.SetNamespace(i.Namespace)
	return object
}

func databaseObjectReady(object *unstructured.Unstructured) bool {
	if !object.GetDeletionTimestamp().IsZero() {
		return false
	}
	switch object.GetKind() {
	case "Cluster":
		conditions, _, _ := unstructured.NestedSlice(object.Object, "status", "conditions")
		for _, item := range conditions {
			condition, ok := item.(map[string]any)
			if !ok || condition["type"] != "Ready" {
				continue
			}
			return condition["status"] == "True" && condition["observedGeneration"] == object.GetGeneration()
		}
	case "Database", "DatabaseRole":
		applied, _, _ := unstructured.NestedBool(object.Object, "status", "applied")
		observed, found, _ := unstructured.NestedInt64(object.Object, "status", "observedGeneration")
		return applied && found && observed == object.GetGeneration()
	}
	return false
}
