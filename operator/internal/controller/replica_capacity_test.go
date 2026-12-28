// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"
)

func TestOperationReadinessPinsInitializerAndAPIToTheSameWriter(t *testing.T) {
	w := newOwnWorkload()
	w.i.UID = "installation-1"
	w.i.Spec.Postgres.Provider = "CloudNativePG"
	w.database.ClusterUID = "cluster-1"
	w.database.Host, w.database.Port, w.database.Database = "pg-rw.test.svc", 5432, "kaname"
	render := func() string {
		t.Helper()
		config, err := w.config()
		if err != nil {
			t.Fatal(err)
		}
		pod := w.deployment(config).Spec.Template.Spec
		want := w.database.writerBinding(w.i)
		seen := map[string]int{}
		for _, container := range append(pod.InitContainers, pod.Containers...) {
			for _, variable := range container.Env {
				if variable.Name != "KANAME_OPERATION_WRITER_BINDING" {
					continue
				}
				if len(want) != 64 || variable.Value != want || variable.ValueFrom != nil {
					t.Fatalf("unexpected writer in %s", container.Name)
				}
				seen[container.Name]++
			}
		}
		if !reflect.DeepEqual(seen, map[string]int{"initialize-db": 1, "kaname": 1}) {
			t.Fatalf("writer binding counts %v", seen)
		}
		return want
	}
	original := render()
	w.database.ClusterUID = "cluster-2"
	if render() == original {
		t.Fatal("a different cluster inherited the previous binding")
	}
	w.i.Spec.Postgres.Provider = "External"
	external := render()
	w.i.UID = "restored-installation"
	if render() == external {
		t.Fatal("a different installation inherited the previous binding")
	}
}

func TestReplicaCapacityKeepsWorkloadAndDatabaseStableDuringScaling(t *testing.T) {
	w := newOwnWorkload()
	w.i.Spec.MaxReplicas = 5
	w.i.Spec.Postgres.CloudNativePG.Cluster.PostgreSQL.MaxConnections = 128

	render := func(replicas int32) (*corev1.ConfigMap, *appsv1.Deployment, databasePlan) {
		t.Helper()
		w.i.Spec.Replicas = replicas
		database, err := planDatabase(w.i, "trust", "server", "replication")
		if err != nil {
			t.Fatalf("replicas=%d: plan database: %v", replicas, err)
		}
		w.database = database
		config, err := w.config()
		if err != nil {
			t.Fatalf("replicas=%d: render config: %v", replicas, err)
		}
		assertReplicaBudget(t, config, 6)
		deployment := w.deployment(config)
		if got := ptr.Deref(deployment.Spec.Replicas, 0); got != replicas {
			t.Fatalf("Deployment replicas=%d, want %d", got, replicas)
		}
		return config, deployment, database
	}

	baseConfig, baseDeployment, baseDatabase := render(1)
	cluster := baseDatabase.Cluster
	if cluster == nil {
		t.Fatal("managed PostgreSQL plan did not render a Cluster")
	}
	assertCNPGField(t, cluster, "128", "spec", "postgresql", "parameters", "max_connections")
	if len(baseDeployment.Spec.Template.Spec.TopologySpreadConstraints) == 0 {
		t.Fatal("initial PodTemplate lacks topology spread for its planned capacity")
	}
	baseRevision := baseDeployment.Spec.Template.Annotations[revisionAnnotation]
	if baseRevision == "" {
		t.Fatal("initial PodTemplate lacks a revision")
	}
	for _, replicas := range []int32{3, 5, 3, 1} {
		config, deployment, database := render(replicas)
		if !reflect.DeepEqual(config.Data, baseConfig.Data) {
			t.Errorf("replicas=%d changed ConfigMap data", replicas)
		}
		if !reflect.DeepEqual(deployment.Spec.Template, baseDeployment.Spec.Template) {
			t.Errorf("replicas=%d changed PodTemplate (revision %q, started at %q)",
				replicas, deployment.Spec.Template.Annotations[revisionAnnotation], baseRevision)
		}
		deployment.Spec.Replicas = baseDeployment.Spec.Replicas
		if !reflect.DeepEqual(deployment, baseDeployment) {
			t.Errorf("replicas=%d changed Deployment fields beyond spec.replicas", replicas)
		}
		if !reflect.DeepEqual(database, baseDatabase) {
			t.Errorf("replicas=%d changed the PostgreSQL plan", replicas)
		}
	}

	w.i.Spec.RestartToken = "restart"
	_, restarted, _ := render(1)
	if revision := restarted.Spec.Template.Annotations[revisionAnnotation]; revision == "" || revision == baseRevision {
		t.Fatalf("restart token did not produce a new revision: started at %q, got %q", baseRevision, revision)
	}
}

func TestReplicaCapacityValidationForPostgresProviders(t *testing.T) {
	for _, provider := range []string{"managed CloudNativePG", "CloudNativePG clusterRef", "External"} {
		t.Run(provider, func(t *testing.T) {
			i := newDatabaseTestInstallation()
			switch provider {
			case "CloudNativePG clusterRef":
				i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: "shared"}}
			case "External":
				i.Spec.Postgres = PostgresSpec{
					Provider: "External", Database: "kaname",
					Endpoint: &PostgresEndpoint{Host: "pg.example.test"},
					Credentials: PostgresCredentials{
						Runtime: databaseSecret("runtime"), Migrator: databaseSecret("migrator"), RoleWriter: databaseSecret("writer"),
					},
				}
			}

			for _, tc := range []struct {
				name         string
				replicas     int32
				maxReplicas  int32
				wantRejected bool
			}{
				{name: "omitted", replicas: 5},
				{name: "at capacity", replicas: 5, maxReplicas: 5},
				{name: "negative", replicas: 1, maxReplicas: -1, wantRejected: true},
				{name: "above capacity", replicas: 5, maxReplicas: 4, wantRejected: true},
				{name: "default replicas above capacity", maxReplicas: 2, wantRejected: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					i.Spec.Replicas, i.Spec.MaxReplicas = tc.replicas, tc.maxReplicas
					_, err := planDatabase(i, "trust", "server", "replication")
					if tc.wantRejected {
						if err == nil || !strings.Contains(err.Error(), "maxReplicas") {
							t.Fatalf("expected a maxReplicas validation error, got %v", err)
						}
					} else if err != nil {
						t.Fatalf("valid replica capacity was rejected: %v", err)
					}
				})
			}
		})
	}
}

func TestReplicaCapacityManagedConnectionsUsePlannedPeak(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.Spec.Replicas = 1
	i.Spec.MaxReplicas = 5
	pg := &i.Spec.Postgres.CloudNativePG.Cluster.PostgreSQL
	pg.MaxConnections = 116
	// One surge pod gives six pods of 19 connections, plus three reserved slots.
	if _, err := planDatabase(i, "", "", ""); err == nil || !strings.Contains(err.Error(), "at least 117") {
		t.Fatalf("expected a requirement of 117 connections at planned peak, got %v", err)
	}
	for _, limit := range []int32{117, 128} {
		pg.MaxConnections = limit
		if _, err := planDatabase(i, "", "", ""); err != nil {
			t.Errorf("maxConnections=%d should satisfy planned peak: %v", limit, err)
		}
	}

	i.Spec.MaxReplicas = 0
	pg.MaxConnections = 116
	if _, err := planDatabase(i, "", "", ""); err != nil {
		t.Fatalf("omitted maxReplicas should size for one desired replica and surge: %v", err)
	}
}

func TestReplicaCapacityOmittedKeepsDesiredReplicaBehavior(t *testing.T) {
	w := newOwnWorkload()
	w.i.Spec.Replicas = 1
	config, err := w.config()
	if err != nil {
		t.Fatal(err)
	}
	assertReplicaBudget(t, config, 2)
	one := w.deployment(config)
	if ptr.Deref(one.Spec.Replicas, 0) != 1 || len(one.Spec.Template.Spec.TopologySpreadConstraints) != 0 {
		t.Fatal("one replica must retain single-pod scheduling")
	}

	w.i.Spec.Replicas = 0 // The default is three replicas.
	config, err = w.config()
	if err != nil {
		t.Fatal(err)
	}
	assertReplicaBudget(t, config, 4)
	three := w.deployment(config)
	if ptr.Deref(three.Spec.Replicas, 0) != 3 || len(three.Spec.Template.Spec.TopologySpreadConstraints) == 0 {
		t.Fatal("three default replicas must retain multi-pod scheduling")
	}
	if one.Spec.Template.Annotations[revisionAnnotation] == three.Spec.Template.Annotations[revisionAnnotation] {
		t.Fatal("scaling without maxReplicas must still revise the PodTemplate")
	}
}

func assertReplicaBudget(t *testing.T, config *corev1.ConfigMap, replicas int32) {
	t.Helper()
	want := fmt.Sprintf("\n    replica-budget: %d\n", replicas)
	if !strings.Contains(config.Data["config.yaml"], want) {
		t.Errorf("ConfigMap is missing PostgreSQL replica-budget=%d", replicas)
	}
}
