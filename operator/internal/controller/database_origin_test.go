// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestManagedCNPGAttestationRetriesOnlyForOriginalBootstrap(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		change      func(*testing.T, client.Client, *unstructured.Unstructured) error
		wantPatches int
	}{
		{"resource version changed", func(t *testing.T, c client.Client, current *unstructured.Unstructured) error {
			current.SetLabels(map[string]string{"changed": "unrelated"})
			return c.Update(t.Context(), current)
		}, 2},
		{"bootstrap changed", func(t *testing.T, c client.Client, current *unstructured.Unstructured) error {
			setCreationTestField(t, current, []any{"SELECT 1"}, "spec", "bootstrap", "initdb", "postInitApplicationSQL")
			return c.Update(t.Context(), current)
		}, 1},
		{"name reused", func(t *testing.T, c client.Client, current *unstructured.Unstructured) error {
			if err := c.Delete(t.Context(), current); err != nil {
				return err
			}
			current.SetUID("replacement")
			current.SetResourceVersion("")
			return c.Create(t.Context(), current)
		}, 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			i := newDatabaseTestInstallation()
			i.UID = "installation"
			plan, err := planDatabase(i, "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			c := databaseReconcileClient(t)
			var patches int
			tracked := interceptor.NewClient(c, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
					o.SetUID("original")
					return c.Create(ctx, o, opts...)
				},
				Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, opts ...client.PatchOption) error {
					patches++
					payload, err := patch.Data(o)
					if err != nil {
						return err
					}
					var fields struct {
						Metadata struct{ UID, ResourceVersion string }
					}
					if err := json.Unmarshal(payload, &fields); err != nil {
						return err
					}
					current := newCNPGObject(i, "Cluster", plan.ClusterName, nil)
					if err := c.Get(ctx, client.ObjectKeyFromObject(o), current); err != nil {
						return err
					}
					if patch.Type() != types.MergePatchType || fields.Metadata.UID != string(current.GetUID()) ||
						fields.Metadata.ResourceVersion != current.GetResourceVersion() {
						t.Fatal("attestation Patch must include the observed UID and resource version")
					}
					if patches == 1 {
						if err := scenario.change(t, c, current); err != nil {
							return err
						}
						return apierrors.NewConflict(cnpgGroupVersion.WithResource("clusters").GroupResource(), o.GetName(), errors.New("resource changed"))
					}
					return c.Patch(ctx, o, patch, opts...)
				},
			})
			s := &installationRun{Reconciler: &Reconciler{Client: tracked, Reader: tracked}, i: i}
			if err := s.ensureCNPGCluster(t.Context(), plan.Cluster); err != nil {
				t.Fatal(err)
			}
			if patches != scenario.wantPatches {
				t.Fatalf("attestation Patch attempts = %d, want %d", patches, scenario.wantPatches)
			}
			current := newCNPGObject(i, "Cluster", plan.ClusterName, nil)
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(current), current); err != nil {
				t.Fatal(err)
			}
			_, annotated := current.GetAnnotations()[cnpgCreationAnnotation]
			if annotated != (scenario.wantPatches == 2) || annotated != (cnpgCreationID(i, "original", current) != "") {
				t.Fatal("unexpected creation attestation after the conflict")
			}
		})
	}
}

func TestManagedCNPGDoesNotInferCreationFromLostResponse(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.UID = "installation"
	c := databaseReconcileClient(t)
	lost := errors.New("the API server committed Create but the client lost the response")
	var creates int
	tracked := interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if o.GetObjectKind().GroupVersionKind() != cnpgGroupVersion.WithKind("Cluster") {
				return c.Create(ctx, o, opts...)
			}
			creates++
			copy := o.DeepCopyObject().(client.Object)
			copy.SetUID("cluster-created-without-response")
			if err := c.Create(ctx, copy, opts...); err != nil {
				return err
			}
			return lost
		},
	})
	s := &installationRun{Reconciler: &Reconciler{Client: tracked, Reader: tracked}, i: i}
	plan, err := planDatabase(i, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ensureCNPGCluster(t.Context(), plan.Cluster); !errors.Is(err, lost) {
		t.Fatalf("first Create = %v, want lost response", err)
	}
	current := newCNPGObject(i, "Cluster", plan.ClusterName, nil)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(current), current); err != nil {
		t.Fatal(err)
	}
	bootstrap, found, err := unstructured.NestedMap(current.Object, "spec", "bootstrap")
	if err != nil || !found {
		t.Fatalf("the committed Cluster is missing bootstrap configuration: %v", err)
	}
	setCNPGReconcileStatus(t, c, i, "Cluster", plan.ClusterName, 1, cnpgTestStatus("Cluster", 1))
	plan, err = planDatabase(i, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ready, reason, err := s.ensureDatabase(t.Context(), &plan)
	if err != nil || ready || reason != "DatabaseObjectsPending" || plan.CreationID != "" || creates != 1 {
		t.Fatalf("reconcile after lost response: ready=%t reason=%s err=%v creationID=%q creates=%d", ready, reason, err, plan.CreationID, creates)
	}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(current), current); err != nil {
		t.Fatal(err)
	}
	assertCNPGField(t, current, bootstrap, "spec", "bootstrap")
	if _, annotated := current.GetAnnotations()[cnpgCreationAnnotation]; annotated {
		t.Fatal("reconciling the retained Cluster minted a new witness")
	}
}

func TestManagedCNPGCreationEvidenceRejectedForOtherCoordinates(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.UID = "installation"
	plan, err := planDatabase(i, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	c := interceptor.NewClient(databaseReconcileClient(t), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			o.SetUID("original")
			return c.Create(ctx, o, opts...)
		},
	})
	s := &installationRun{Reconciler: &Reconciler{Client: c, Reader: c}, i: i}
	if err := s.ensureCNPGCluster(t.Context(), plan.Cluster); err != nil {
		t.Fatal(err)
	}
	cluster := newCNPGObject(i, "Cluster", plan.ClusterName, nil)
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(cluster), cluster); err != nil {
		t.Fatal(err)
	}
	if cnpgCreationID(i, cluster.GetUID(), cluster) == "" {
		t.Fatal("the unmodified Cluster must carry creation evidence")
	}
	for _, scenario := range []struct {
		name   string
		mutate func(*KanameInstallation, *unstructured.Unstructured)
	}{
		{"cloned UID", func(_ *KanameInstallation, o *unstructured.Unstructured) { o.SetUID("cloned") }},
		{"other name", func(_ *KanameInstallation, o *unstructured.Unstructured) { o.SetName("other-pg") }},
		{"other namespace", func(_ *KanameInstallation, o *unstructured.Unstructured) { o.SetNamespace("other") }},
		{"other owner", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			annotations := o.GetAnnotations()
			annotations[retainedByAnnotation] = "other"
			o.SetAnnotations(annotations)
		}},
		{"other database", func(i *KanameInstallation, _ *unstructured.Unstructured) { i.Spec.Postgres.Database = "other" }},
		{"other migrator", func(i *KanameInstallation, _ *unstructured.Unstructured) { i.Spec.Postgres.Roles.Migrator = "other" }},
		{"no attestation", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			o.SetAnnotations(map[string]string{retainedByAnnotation: string(i.UID)})
		}},
		{"different SQL", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			setCreationTestField(t, o, []any{"SELECT 1"}, "spec", "bootstrap", "initdb", "postInitApplicationSQL")
		}},
		{"recovery", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			setCreationTestField(t, o, map[string]any{"source": "other"}, "spec", "bootstrap", "recovery")
		}},
		{"pg_basebackup", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			setCreationTestField(t, o, map[string]any{"source": "other"}, "spec", "bootstrap", "pg_basebackup")
		}},
		{"logical import", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			setCreationTestField(t, o, map[string]any{"source": "other"}, "spec", "bootstrap", "initdb", "import")
		}},
		{"replica", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			setCreationTestField(t, o, true, "spec", "replica", "enabled")
		}},
		{"PVC source", func(_ *KanameInstallation, o *unstructured.Unstructured) {
			setCreationTestField(t, o, "existing-data", "spec", "storage", "pvcTemplate", "volumeName")
		}},
		{"cluster reference", func(i *KanameInstallation, o *unstructured.Unstructured) {
			i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: o.GetName()}}
		}},
		{"external provider", func(i *KanameInstallation, _ *unstructured.Unstructured) { i.Spec.Postgres.Provider = "External" }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			installation := i.DeepCopyObject().(*KanameInstallation)
			changed := cluster.DeepCopy()
			scenario.mutate(installation, changed)
			if cnpgCreationID(installation, changed.GetUID(), changed) != "" {
				t.Fatal("unexpected creation evidence")
			}
		})
	}
	setCNPGReconcileStatus(t, c, i, "Cluster", plan.ClusterName, 1, cnpgTestStatus("Cluster", 1))
	for _, provider := range []string{"External", "CloudNativePG"} {
		t.Run(provider+" plan", func(t *testing.T) {
			installation := i.DeepCopyObject().(*KanameInstallation)
			pg := &installation.Spec.Postgres
			pg.Provider = provider
			if provider == "External" {
				pg.CloudNativePG = nil
				pg.Endpoint = &PostgresEndpoint{Host: plan.Host}
				pg.Credentials = PostgresCredentials{Runtime: plan.Runtime, Migrator: plan.Migrator, RoleWriter: plan.RoleWriter}
			} else {
				pg.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: cluster.GetName()}}
				// A clusterRef uses different role names from its bootstrap owner.
				pg.Roles.Migrator = "other_owner"
			}
			otherPlan, err := planDatabase(installation, "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			s := &installationRun{Reconciler: &Reconciler{Client: c, Reader: c}, i: installation}
			if _, _, err := s.ensureDatabase(t.Context(), &otherPlan); err != nil {
				t.Fatal(err)
			}
			w := workloadPlan{i: installation, database: otherPlan, authn: secretVolume("authn", "keys", nil)}
			assertInitializerCreationID(t, w.deployment(&corev1.ConfigMap{}), "")
		})
	}
}

func setCreationTestField(t *testing.T, cluster *unstructured.Unstructured, value any, path ...string) {
	t.Helper()
	if err := unstructured.SetNestedField(cluster.Object, value, path...); err != nil {
		t.Fatal(err)
	}
}

func assertInitializerCreationID(t *testing.T, deployment *appsv1.Deployment, id string) {
	t.Helper()
	var count int
	pod := deployment.Spec.Template.Spec
	for _, container := range slices.Concat(pod.InitContainers, pod.Containers) {
		for _, env := range container.Env {
			if env.Name == initialization.CreationIDEnv {
				if id == "" || env.Value != id || container.Name != databaseInitName {
					t.Fatalf("unexpected creation UUID in container %s", container.Name)
				}
				count++
			}
		}
	}
	if (id == "" && count != 0) || (id != "" && count != 1) {
		t.Fatalf("creation UUID appears in %d environment entries", count)
	}
}
