// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestWriterBindingUsesTheClusterRatherThanItsCurrentPrimary(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.UID = "first-installation"
	p, err := planDatabase(i, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.writerBinding(i) != "" {
		t.Fatal("an unobserved Cluster cannot identify a writer")
	}
	p.ClusterUID = "first-cluster"
	original := p.writerBinding(i)
	i.Spec.RestartToken = "restart"
	i.Annotations = map[string]string{"install.kaname.cloud/postgres-lineage": "ignored-for-cnpg"}
	if len(original) != 64 || p.writerBinding(i) != original {
		t.Fatal("ordinary rollout changed the identity of a managed writer")
	}
	p.ClusterUID = "new-cluster"
	if p.writerBinding(i) == original {
		t.Fatal("cluster name reuse preserved the identity of the previous database")
	}
	i.Spec.Postgres.Provider = "External"
	p.ClusterUID = ""
	original = p.writerBinding(i)
	i.Annotations["install.kaname.cloud/postgres-lineage"] = "external-copy"
	if len(original) != 64 || p.writerBinding(i) == original {
		t.Fatal("explicit external restore reused the previous attachment")
	}
	original = p.writerBinding(i)
	i.UID = "second-installation"
	if p.writerBinding(i) == original {
		t.Fatal("a new installation reused a previous writer binding")
	}
	i.UID = "first-installation"
	p.Database = "another"
	if p.writerBinding(i) == original {
		t.Fatal("a different database reused an existing writer binding")
	}
}

func TestPlanNewCloudNativePG(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.UID = "installation-uid"
	plan, err := planDatabase(i, "trust", "pg-server", "pg-replication")
	if err != nil {
		t.Fatal(err)
	}
	if plan.ClusterName != "iam-pg" || plan.Host != "iam-pg-rw.kaname.svc" || plan.Port != 5432 || plan.Database != "kaname" {
		t.Fatalf("unexpected database coordinates: %+v", plan)
	}
	cluster := plan.Cluster
	if cluster.GroupVersionKind() != cnpgGroupVersion.WithKind("Cluster") || cluster.GetNamespace() != "kaname" {
		t.Fatalf("unexpected cluster identity: %v %s", cluster.GroupVersionKind(), cluster.GetNamespace())
	}
	assertCNPGField(t, cluster, int64(1), "spec", "instances")
	assertCNPGField(t, cluster, false, "spec", "enableSuperuserAccess")
	assertCNPGField(t, cluster, "30Gi", "spec", "storage", "size")
	assertCNPGField(t, cluster, defaultCNPGImage, "spec", "imageName")
	assertCNPGField(t, cluster, "kaname", "spec", "bootstrap", "initdb", "database")
	assertCNPGField(t, cluster, "kaname_owner", "spec", "bootstrap", "initdb", "owner")
	assertCNPGField(t, cluster, nil, "spec", "bootstrap", "initdb", "postInitApplicationSQL")
	assertCNPGField(t, cluster, map[string]any{
		"serverCASecret": "trust", "serverTLSSecret": "pg-server",
		"clientCASecret": "trust", "replicationTLSSecret": "pg-replication",
	}, "spec", "certificates")
	if len(plan.Roles) != 3 || plan.DatabaseObject == nil || plan.RuntimeRole != "kaname_runtime" || plan.RoleWriterRole != "kaname_role_writer" {
		t.Fatalf("unexpected database role or objects: %+v", plan)
	}
	migrator := plan.Roles[0]
	runtime := plan.Roles[1]
	roleWriter := plan.Roles[2]
	database := plan.DatabaseObject
	if migrator.GetKind() != "DatabaseRole" || runtime.GetKind() != "DatabaseRole" || roleWriter.GetKind() != "DatabaseRole" || database.GetKind() != "Database" {
		t.Fatal("expected three DatabaseRole resources and a Database resource")
	}
	if plan.Migrator.Source.Secret.Name != "iam-pg-app" || plan.Runtime.Source.Secret.Name != "iam-pg-runtime-password" ||
		plan.RoleWriter.Source.Secret.Name != "iam-pg-role-writer-password" {
		t.Fatal("expected native, distinct login Secrets")
	}
	assertCNPGField(t, migrator, nil, "spec", "password")
	assertCNPGField(t, migrator, "kaname_owner", "spec", "name")
	assertCNPGField(t, runtime, "kaname_runtime", "spec", "name")
	assertCNPGField(t, runtime, "generate", "spec", "password", "mode")
	assertCNPGField(t, runtime, plan.Runtime.Source.Secret.Name, "spec", "password", "secret")
	assertCNPGField(t, roleWriter, "kaname_role_writer", "spec", "name")
	assertCNPGField(t, roleWriter, "generate", "spec", "password", "mode")
	assertCNPGField(t, roleWriter, plan.RoleWriter.Source.Secret.Name, "spec", "password", "secret")
	for _, role := range []*unstructured.Unstructured{runtime, migrator, roleWriter} {
		assertCNPGField(t, role, true, "spec", "login")
		assertCNPGField(t, role, "retain", "spec", "databaseRoleReclaimPolicy")
		for _, privilege := range []string{"inherit", "superuser", "createdb", "createrole", "replication", "bypassrls"} {
			assertCNPGField(t, role, false, "spec", privilege)
		}
	}
	assertCNPGField(t, database, "kaname_owner", "spec", "owner")
	assertCNPGField(t, database, "retain", "spec", "databaseReclaimPolicy")
	requiredDatabasePrivileges := []any{
		map[string]any{"name": "kaname_runtime", "type": "grant"},
		map[string]any{"name": "kaname_role_writer", "type": "grant"},
		map[string]any{"name": "public", "type": "revoke"},
	}
	assertCNPGField(t, database, requiredDatabasePrivileges, "spec", "permissions", "connect")
	assertCNPGField(t, database, requiredDatabasePrivileges, "spec", "permissions", "temporary")
	assertCNPGField(t, database, []any{map[string]any{
		"name": "public", "owner": "kaname_owner",
		"permissions": map[string]any{
			"create": []any{
				map[string]any{"name": "public", "type": "revoke"},
				map[string]any{"name": "kaname_runtime", "type": "revoke"},
				map[string]any{"name": "kaname_role_writer", "type": "revoke"},
			},
			"usage": []any{map[string]any{"name": "kaname_runtime", "type": "grant"}},
		},
	}}, "spec", "schemas")
}

func TestManagedCNPGClusterKeepsRetainedBootstrap(t *testing.T) {
	for _, tc := range []struct {
		name      string
		bootstrap map[string]any
	}{
		{name: "absent"},
		{name: "legacy initdb", bootstrap: map[string]any{
			"initdb": map[string]any{"database": "kaname", "owner": "kaname_owner"},
		}},
		{name: "custom initdb", bootstrap: map[string]any{
			"initdb": map[string]any{
				"database": "kaname", "owner": "kaname_owner",
				"postInitApplicationSQL": []any{"SELECT 'existing command'"},
				"localeCollate":          "C",
			},
		}},
		{name: "recovery", bootstrap: map[string]any{
			"recovery": map[string]any{"source": "external-backup"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := newDatabaseTestInstallation()
			i.UID = "installation-uid"
			plan, err := planDatabase(i, "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			spec := map[string]any{"instances": int64(2)}
			if tc.bootstrap != nil {
				spec["bootstrap"] = tc.bootstrap
			}
			current := newCNPGObject(i, "Cluster", plan.ClusterName, spec)
			current.SetAnnotations(map[string]string{retainedByAnnotation: string(i.UID)})
			current.SetResourceVersion("19")
			c := databaseReconcileClient(t, current)
			applied := false
			tracked := interceptor.NewClient(c, interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if patch.Type() == types.ApplyPatchType {
						applied = true
						cluster := o.(*unstructured.Unstructured)
						var want any
						if tc.bootstrap != nil {
							want = tc.bootstrap
						}
						assertCNPGField(t, cluster, want, "spec", "bootstrap")
						assertCNPGField(t, cluster, int64(1), "spec", "instances")
						if cluster.GetResourceVersion() != current.GetResourceVersion() {
							t.Fatal("managed Cluster apply must be based on the observed resource version")
						}
					}
					return c.Patch(ctx, o, patch, opts...)
				},
			})
			s := &installationRun{Reconciler: &Reconciler{Client: tracked, Reader: tracked}, i: i}
			if err := s.ensureCNPGCluster(t.Context(), plan.Cluster); err != nil {
				t.Fatal(err)
			}
			if !applied {
				t.Fatal("managed Cluster update was not applied")
			}
		})
	}
}

func TestManagedCapacityIsStableThroughScalingAndRollout(t *testing.T) {
	i := newDatabaseTestInstallation()
	pg := &i.Spec.Postgres.CloudNativePG.Cluster.PostgreSQL
	plan, err := planDatabase(i, "trust", "server", "replication")
	if err != nil {
		t.Fatal(err)
	}
	assertCNPGField(t, plan.Cluster, nil, "spec", "postgresql", "parameters")
	pg.MaxConnections = 128
	pg.Synchronous = &CNPGSynchronousSpec{Method: "any", Number: 1}
	i.Spec.Postgres.CloudNativePG.Cluster.Instances = 3
	var previous any
	for _, n := range []int32{1, 3, 5, 3, 1} {
		i.Spec.Replicas = n
		plan, err := planDatabase(i, "trust", "server", "replication")
		if err != nil {
			t.Fatalf("replicas=%d: %v", n, err)
		}
		cluster := plan.Cluster
		assertCNPGField(t, cluster, "128", "spec", "postgresql", "parameters", "max_connections")
		assertCNPGField(t, cluster, "any", "spec", "postgresql", "synchronous", "method")
		if previous != nil && !reflect.DeepEqual(previous, cluster.Object["spec"]) {
			t.Fatal("scaling Kaname unexpectedly reconfigured PostgreSQL")
		}
		previous = cluster.Object["spec"]
	}
	i.Spec.Replicas = 5
	pg.MaxConnections = 116 // 6 pods × (10 + 3 + 4 + 2) plus 3 reserved slots require 117.
	if _, err := planDatabase(i, "", "", ""); err == nil || !strings.Contains(err.Error(), "at least 117") {
		t.Fatalf("insufficient rollout capacity was not diagnosed: %v", err)
	}
	pg.MaxConnections = 117
	if _, err := planDatabase(i, "", "", ""); err != nil {
		t.Fatal(err)
	}
	i.Spec.Replicas = 1<<31 - 1
	if _, err := planDatabase(i, "", "", ""); err == nil {
		t.Fatal("replica-budget overflow must not admit the installation")
	}
}

func TestPlanHighlyAvailableCloudNativePG(t *testing.T) {
	i := newDatabaseTestInstallation()
	clusterSpec := i.Spec.Postgres.CloudNativePG.Cluster
	clusterSpec.Instances = 3
	clusterSpec.Storage.StorageClass = "ssd"
	clusterSpec.ImageName = "registry.example/postgresql:18.4-system-trixie"
	clusterSpec.PostgreSQL.Synchronous = &CNPGSynchronousSpec{Method: "any", Number: 1, DataDurability: "required"}
	plan, err := planDatabase(i, "trust", "pg-server", "pg-replication")
	if err != nil {
		t.Fatal(err)
	}
	cluster := plan.Cluster
	assertCNPGField(t, cluster, int64(3), "spec", "instances")
	assertCNPGField(t, cluster, "required", "spec", "affinity", "podAntiAffinityType")
	assertCNPGField(t, cluster, "ssd", "spec", "storage", "storageClass")
	assertCNPGField(t, cluster, clusterSpec.ImageName, "spec", "imageName")
	assertCNPGField(t, cluster, map[string]any{
		"method": "any", "number": int64(1), "dataDurability": "required",
	}, "spec", "postgresql", "synchronous")
}

func TestPlanExistingCloudNativePG(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: "shared"}}
	plan, err := planDatabase(i, "trust", "pg-server", "pg-replication")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Cluster != nil || plan.ClusterName != "shared" || plan.Host != "shared-rw.kaname.svc" || len(plan.Roles) != 3 || plan.DatabaseObject == nil {
		t.Fatalf("unexpected plan for existing cluster: %+v", plan)
	}
	for _, role := range plan.Roles {
		assertCNPGField(t, role, "shared", "spec", "cluster", "name")
	}
	assertCNPGField(t, plan.DatabaseObject, "shared", "spec", "cluster", "name")
	migrator := plan.Roles[0]
	assertCNPGField(t, migrator, "generate", "spec", "password", "mode")
	assertCNPGField(t, migrator, "iam-pg-migrator-password", "spec", "password", "secret")
	if plan.Migrator.Source.Secret.Name != "iam-pg-migrator-password" {
		t.Fatal("migrator must consume the Secret generated by its DatabaseRole")
	}
	i.Spec.Postgres.CloudNativePG.ClusterRef.Namespace = "other"
	if _, err := planDatabase(i, "trust", "pg-server", "pg-replication"); err == nil {
		t.Fatal("expected a cross-namespace cluster reference to fail")
	}
}

func TestPlanExternalPostgresUsesIndependentSources(t *testing.T) {
	i := newDatabaseTestInstallation()
	runtime := databaseSecret("runtime")
	migrator := CredentialSource{Source: CredentialReference{SecretsStoreCSI: &ObjectReference{
		APIGroup: "secrets-store.csi.x-k8s.io", Kind: "SecretProviderClass", Name: "migrator",
	}}}
	roleWriter := databaseSecret("role-writer")
	i.Spec.Postgres = PostgresSpec{
		Provider: "External", Database: "kaname",
		Endpoint:    &PostgresEndpoint{Host: "pg.example.test", Port: 6432},
		Credentials: PostgresCredentials{Runtime: runtime, Migrator: migrator, RoleWriter: roleWriter},
	}
	plan, err := planDatabase(i, "trust", "pg-server", "pg-replication")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Cluster != nil || plan.ClusterName != "" || len(plan.Roles) != 0 || plan.DatabaseObject != nil || plan.RuntimeRole != "" || plan.RoleWriterRole != "" {
		t.Fatalf("external provider must only plan its connection: %+v", plan)
	}
	if !reflect.DeepEqual(plan.Runtime, runtime) || !reflect.DeepEqual(plan.Migrator, migrator) || !reflect.DeepEqual(plan.RoleWriter, roleWriter) {
		t.Fatal("external database credential references changed")
	}
	if plan.Host != "pg.example.test" || plan.Port != 6432 || plan.Database != "kaname" {
		t.Fatalf("external database coordinates changed: %+v", plan)
	}
}

func TestCloudNativePGReadinessRequiresCurrentGeneration(t *testing.T) {
	i := newDatabaseTestInstallation()
	for _, kind := range []string{"Cluster", "Database", "DatabaseRole"} {
		t.Run(kind, func(t *testing.T) {
			object := newCNPGObject(i, kind, "test", nil)
			object.SetGeneration(2)
			if databaseObjectReady(object) {
				t.Fatal("object with missing status is ready")
			}
			stale, ready := cnpgTestStatus(kind, 1), cnpgTestStatus(kind, 2)
			object.Object["status"] = stale
			if databaseObjectReady(object) {
				t.Fatal("stale status is ready")
			}
			object.Object["status"] = ready
			if !databaseObjectReady(object) {
				t.Fatal("positive current status is not ready")
			}
			now := metav1.Now()
			object.SetDeletionTimestamp(&now)
			if databaseObjectReady(object) {
				t.Fatal("deleting object is ready")
			}
		})
	}
}

func cnpgTestStatus(kind string, observed int64) map[string]any {
	if kind == "Cluster" {
		return map[string]any{"conditions": []any{map[string]any{
			"type": "Ready", "status": "True", "observedGeneration": observed,
		}}}
	}
	return map[string]any{"applied": true, "observedGeneration": observed}
}

func newDatabaseTestInstallation() *KanameInstallation {
	return &KanameInstallation{
		ObjectMeta: metav1.ObjectMeta{Name: "iam", Namespace: "kaname"},
		Spec: InstallationSpec{Postgres: PostgresSpec{
			Provider: "CloudNativePG", Database: "kaname",
			Roles: PostgresRoles{Runtime: "kaname_runtime", Migrator: "kaname_owner", RoleWriter: "kaname_role_writer"},
			CloudNativePG: &CloudNativePGSpec{Cluster: &CNPGClusterSpec{
				Storage: CNPGStorageSpec{Size: "30Gi"},
			}},
		}},
	}
}

func assertCNPGField(t *testing.T, object *unstructured.Unstructured, want any, path ...string) {
	t.Helper()
	got, _, err := unstructured.NestedFieldNoCopy(object.Object, path...)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%s %s %s = %#v, want %#v (error %v)", object.GetKind(), object.GetName(), strings.Join(path, "."), got, want, err)
	}
}
