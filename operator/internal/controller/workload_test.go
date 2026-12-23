// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestDeploymentMountsMigratorCredentialsOnlyInDatabaseInit(t *testing.T) {
	i := newDatabaseTestInstallation()
	w := workloadPlan{
		i: i, image: "kaname:release", operatorImage: "operator:release",
		database: databasePlan{
			Runtime: databaseSecret("runtime"), Migrator: databaseSecret("migrator"), RoleWriter: databaseSecret("writer"),
		},
		authn: secretVolume("authn", "keys", nil),
	}
	pod := w.deployment("release", w.initializeDatabase("kaname_runtime")).Spec.Template.Spec
	if pod.ServiceAccountName != w.apiName() || len(pod.InitContainers) != 2 || pod.InitContainers[1].Name != databaseInitName {
		t.Fatal("database init must precede Kaname in the application Pod")
	}
	if pod.EnableServiceLinks == nil || *pod.EnableServiceLinks {
		t.Fatal("Kubernetes Service variables must not override Kaname configuration")
	}
	for _, containers := range [][]corev1.Container{pod.InitContainers, pod.Containers} {
		for _, container := range containers {
			for _, mount := range container.VolumeMounts {
				if mount.Name == migrationVolume && (container.Name != databaseInitName || !mount.ReadOnly || mount.MountPath != postgresMount) {
					t.Fatalf("unexpected migrator mount on %s: %+v", container.Name, mount)
				}
			}
		}
	}
	probe := w.checkRuntime("first")
	replacement := w.checkRuntime("second")
	if probe.Name != replacement.Name || probe.Annotations[revisionAnnotation] == replacement.Annotations[revisionAnnotation] {
		t.Fatal("preflight revisions must share a single Job name")
	}
}

func TestMigrationReadinessRequiresEveryInitToSucceed(t *testing.T) {
	pod := corev1.Pod{Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{
		Name:  databaseInitName,
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}},
	}}}}
	if reason, _ := migrationPending([]corev1.Pod{pod}, 2); reason != "InitializationPending" {
		t.Fatalf("expected a second replica to be pending, got %q", reason)
	}
	if reason, _ := migrationPending([]corev1.Pod{pod, pod}, 2); reason != "" {
		t.Fatalf("successful initialization was not accepted: %s", reason)
	}
	failed := pod.DeepCopy()
	failed.Status.InitContainerStatuses[0].State.Terminated.ExitCode = 1
	if reason, _ := migrationPending([]corev1.Pod{pod, *failed}, 2); reason != "InitializationFailed" {
		t.Fatalf("failed initialization was not reported: %s", reason)
	}
}
