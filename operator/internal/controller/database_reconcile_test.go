// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
)

func TestReconcileCloudNativePGWaitsForAllRolesBeforeDatabaseAndWorkload(t *testing.T) {
	i := newTLSInstallation(true)
	i.Spec.Postgres = newDatabaseTestInstallation().Spec.Postgres
	i.Spec.Access.ServiceNameForm = "claim-{service}"
	i.Spec.Access.TrustedForwarderSANs = []string{"spiffe://example/ns/team/sa/claim-api-gateway"}
	c := databaseReconcileClient(t, i)
	var operations []string
	tracked := traceDatabaseReconcile(interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if o.GetObjectKind().GroupVersionKind() == cnpgGroupVersion.WithKind("Cluster") {
				if _, found := o.GetAnnotations()[cnpgCreationAnnotation]; found || o.GetUID() != "" {
					t.Fatal("Cluster Create must contain no creation witness or preassigned UID")
				}
				o.SetUID("api-cluster-uid")
				for key, value := range map[string]string{"encoding": "UTF8", "localeCollate": "C", "localeCType": "C"} {
					setCreationTestField(t, o.(*unstructured.Unstructured), value, "spec", "bootstrap", "initdb", key)
				}
			}
			return c.Create(ctx, o, opts...)
		},
	}), &operations)
	r := &Reconciler{Client: tracked, Reader: tracked, ReleaseVersion: "test", ReleaseImage: "kaname:test", OperatorImage: "operator:test"}
	key := client.ObjectKeyFromObject(i)
	reconcile := func(reason string, want ...string) {
		t.Helper()
		operations = nil
		result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: key})
		if err != nil || result.RequeueAfter != resync {
			t.Fatalf("reconcile waiting for %s: result=%+v, err=%v", reason, result, err)
		}
		assertDatabaseOperations(t, operations, want)
		current := &KanameInstallation{}
		if err := c.Get(t.Context(), key, current); err != nil {
			t.Fatal(err)
		}
		condition := meta.FindStatusCondition(current.Status.Conditions, "DatabaseReady")
		if current.Status.Phase != "PostgreSQL" || condition == nil || condition.Reason != reason || condition.Status != metav1.ConditionFalse {
			t.Fatalf("expected PostgreSQL phase with DatabaseReady=False/%s, got phase=%s condition=%+v", reason, current.Status.Phase, condition)
		}
	}

	const generation = 2
	const db = "claim-pg"
	reconcile("ClusterPending")
	cluster := newCNPGObject(i, "Cluster", db, nil)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(cluster), cluster); err != nil {
		t.Fatal(err)
	}
	id := cnpgCreationID(i, "api-cluster-uid", cluster)
	if !dborigin.ValidProvisioningID(id) || cluster.GetAnnotations()[cnpgCreationAnnotation] != "api-cluster-uid/"+id {
		t.Fatal("the successful Cluster Create did not establish an attested provisioning UUID")
	}
	sql, err := dborigin.ProvisionedSQL(string(i.UID), id)
	if err != nil {
		t.Fatal(err)
	}
	assertCNPGField(t, cluster, []any{sql}, "spec", "bootstrap", "initdb", "postInitApplicationSQL")
	setCNPGReconcileStatus(t, c, i, "Cluster", db, generation, cnpgTestStatus("Cluster", generation))

	reconcile("DatabaseObjectsPending",
		"get DatabaseRole/claim-pg-migrator", "create DatabaseRole/claim-pg-migrator",
		"get DatabaseRole/claim-pg-runtime", "create DatabaseRole/claim-pg-runtime",
		"get DatabaseRole/claim-pg-role-writer", "create DatabaseRole/claim-pg-role-writer")

	const runtimeRole = "claim-pg-runtime"
	setCNPGReconcileStatus(t, c, i, "DatabaseRole", "claim-pg-migrator", generation, cnpgTestStatus("DatabaseRole", generation))
	setCNPGReconcileStatus(t, c, i, "DatabaseRole", "claim-pg-role-writer", generation, cnpgTestStatus("DatabaseRole", generation))
	roleUpdates := []string{
		"get DatabaseRole/claim-pg-migrator", "patch DatabaseRole/claim-pg-migrator",
		"get DatabaseRole/claim-pg-runtime", "patch DatabaseRole/claim-pg-runtime",
		"get DatabaseRole/claim-pg-role-writer", "patch DatabaseRole/claim-pg-role-writer",
	}
	setCNPGReconcileStatus(t, c, i, "DatabaseRole", runtimeRole, generation, map[string]any{"applied": false, "observedGeneration": int64(generation)})
	reconcile("DatabaseObjectsPending", roleUpdates...)
	setCNPGReconcileStatus(t, c, i, "DatabaseRole", runtimeRole, generation, cnpgTestStatus("DatabaseRole", generation-1))
	reconcile("DatabaseObjectsPending", roleUpdates...)

	setCNPGReconcileStatus(t, c, i, "DatabaseRole", runtimeRole, generation, cnpgTestStatus("DatabaseRole", generation))
	reconcile("DatabaseObjectsPending", append(slices.Clone(roleUpdates), "get Database/claim-pg", "create Database/claim-pg")...)
	setCNPGReconcileStatus(t, c, i, "Database", db, generation, cnpgTestStatus("Database", generation-1))
	databaseUpdates := append(slices.Clone(roleUpdates), "get Database/claim-pg", "patch Database/claim-pg")
	reconcile("DatabaseObjectsPending", databaseUpdates...)

	setCNPGReconcileStatus(t, c, i, "Database", db, generation, cnpgTestStatus("Database", generation))
	reconcile("DatabaseCheckPending", append(databaseUpdates,
		"get ServiceAccount/claim-api", "create ServiceAccount/claim-api",
		"get Deployment/claim-api", "create Deployment/claim-api")...)
	deployment := &appsv1.Deployment{}
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: i.Namespace, Name: "claim-api"}, deployment); err != nil {
		t.Fatal(err)
	}
	assertInitializerCreationID(t, deployment, id)
	revision := deployment.Spec.Template.Annotations[initializerRevisionAnnotation]
	reconcile("DatabaseCheckPending", append(databaseUpdates,
		"get ServiceAccount/claim-api", "patch ServiceAccount/claim-api",
		"get Deployment/claim-api", "patch Deployment/claim-api")...)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(deployment), deployment); err != nil {
		t.Fatal(err)
	}
	assertInitializerCreationID(t, deployment, id)
	if revision == "" || deployment.Spec.Template.Annotations[initializerRevisionAnnotation] != revision {
		t.Fatal("the second reconciliation changed the initializer revision")
	}
}

func TestEnsureCloudNativePGRoleConflictStopsReconcile(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.UID = "installation"
	i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: "shared"}}
	plan, err := planDatabase(i, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	cluster := newCNPGObject(i, "Cluster", "shared", nil)
	cluster.SetGeneration(1)
	cluster.Object["status"] = cnpgTestStatus("Cluster", 1)
	foreign := plan.Roles[1].DeepCopy()
	foreign.SetAnnotations(map[string]string{retainedByAnnotation: "other-installation"})
	c := databaseReconcileClient(t, cluster, foreign)
	var operations []string
	tracked := traceDatabaseReconcile(c, &operations)
	s := &installationRun{Reconciler: &Reconciler{Client: tracked, Reader: tracked}, i: i}

	ready, reason, err := s.ensureDatabase(t.Context(), &plan)
	if ready || reason != "DatabaseObjectsPending" || !errors.Is(err, errResourceConflict) {
		t.Fatalf("expected to report a role ownership conflict: ready=%t, reason=%s, err=%v", ready, reason, err)
	}
	assertDatabaseOperations(t, operations, []string{
		"get DatabaseRole/iam-pg-migrator", "create DatabaseRole/iam-pg-migrator", "get DatabaseRole/iam-pg-runtime",
	})
}

func TestEnsureCloudNativePGRejectsReferencedBootstrapOwnerBeforeRoles(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.UID = "installation"
	i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: "shared"}}
	plan, err := planDatabase(i, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"initdb", "recovery", "pg_basebackup"} {
		t.Run(mode, func(t *testing.T) {
			cluster := newCNPGObject(i, "Cluster", "shared", map[string]any{
				"bootstrap": map[string]any{mode: map[string]any{"owner": i.Spec.Postgres.Roles.RoleWriter}},
			})
			cluster.SetGeneration(1)
			cluster.Object["status"] = cnpgTestStatus("Cluster", 1)
			c := databaseReconcileClient(t, cluster)
			var operations []string
			tracked := traceDatabaseReconcile(c, &operations)
			s := &installationRun{Reconciler: &Reconciler{Client: tracked, Reader: tracked}, i: i}

			ready, reason, err := s.ensureDatabase(t.Context(), &plan)
			if ready || reason != "DatabaseRolesConflict" || err == nil {
				t.Fatalf("expected bootstrap-owner conflict: ready=%t, reason=%s, err=%v", ready, reason, err)
			}
			assertDatabaseOperations(t, operations, nil)
		})
	}
}

func databaseReconcileClient(t *testing.T, objects ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	AddToScheme(scheme)
	statuses := []client.Object{&KanameInstallation{}}
	for _, kind := range []string{"Cluster", "DatabaseRole", "Database"} {
		object := &unstructured.Unstructured{}
		object.SetGroupVersionKind(cnpgGroupVersion.WithKind(kind))
		statuses = append(statuses, object)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(statuses...).WithObjects(objects...).Build()
}

func setCNPGReconcileStatus(t *testing.T, c client.Client, i *KanameInstallation, kind, name string, generation int64, status map[string]any) {
	t.Helper()
	object := newCNPGObject(i, kind, name, nil)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(object), object); err != nil {
		t.Fatal(err)
	}
	// The fake client does not manage generation when CNPG resources change.
	if object.GetGeneration() != generation {
		object.SetGeneration(generation)
		if err := c.Update(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	object.Object["status"] = status
	if err := c.Status().Update(t.Context(), object); err != nil {
		t.Fatal(err)
	}
}

func traceDatabaseReconcile(c client.WithWatch, operations *[]string) client.WithWatch {
	record := func(verb string, o client.Object, name string) {
		kind := o.GetObjectKind().GroupVersionKind().Kind
		switch kind {
		case "DatabaseRole", "Database", "ServiceAccount", "Deployment":
			*operations = append(*operations, verb+" "+kind+"/"+name)
		}
	}
	return interceptor.NewClient(c, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
			record("get", o, key.Name)
			return c.Get(ctx, key, o, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			record("create", o, o.GetName())
			return c.Create(ctx, o, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
			record("patch", o, o.GetName())
			return c.Patch(ctx, o, patch, opts...)
		},
	})
}

func assertDatabaseOperations(t *testing.T, operations, want []string) {
	t.Helper()
	if !slices.Equal(operations, want) {
		t.Fatalf("unexpected database and workload operations\n got %v\nwant %v", operations, want)
	}
}
