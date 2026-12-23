// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"reflect"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestPodChecksRuntimeBeforeMigrationWithSeparateCredentials(t *testing.T) {
	w := workloadPlan{
		i: newDatabaseTestInstallation(), image: "kaname:release", operatorImage: "operator:release",
		database: databasePlan{
			Runtime: databaseSecret("runtime"), RuntimeRole: "kaname_runtime",
			Migrator: databaseSecret("migrator"), RoleWriter: databaseSecret("writer"),
		},
		authn: secretVolume("authn", "keys", nil),
	}
	w.i.UID = "installation"
	w.authn.Secret.Optional = ptr.To(true)
	deployment := w.deployment(&corev1.ConfigMap{})
	pod := deployment.Spec.Template.Spec
	if pod.ServiceAccountName != w.apiName() || len(pod.InitContainers) != 3 ||
		pod.InitContainers[0].Name != "install-launcher" || pod.InitContainers[1].Name != "db-check" ||
		pod.InitContainers[2].Name != "initialize-db" || len(pod.Containers) != 1 || pod.Containers[0].Name != "kaname" {
		t.Fatal("expected launcher, db-check, initialize-db and then Kaname in the application Pod")
	}
	if pod.EnableServiceLinks == nil || *pod.EnableServiceLinks {
		t.Fatal("Kubernetes Service variables must not override Kaname configuration")
	}
	check, migrator := pod.InitContainers[1], pod.InitContainers[2]
	if !slices.Equal(check.Command, []string{launcherPath, "check-runtime"}) || !slices.Equal(migrator.Command, []string{launcherPath, "initialize"}) ||
		check.Image != w.image || migrator.Image != w.image || !slices.ContainsFunc(check.Env, func(e corev1.EnvVar) bool {
		return e.Name == "KANAME_PG_RUNTIME_ROLE" && e.Value == "kaname_runtime"
	}) {
		t.Fatal("db-check must validate the configured runtime role before initialization using the product image")
	}
	for _, container := range append(slices.Clone(pod.InitContainers), pod.Containers...) {
		var mounts []string
		for _, mount := range container.VolumeMounts {
			switch mount.Name {
			case "database", "migration-database", "role-writer", "db-check", "authn", "authn-ready":
				mounts = append(mounts, mount.Name)
				writable := container.Name == "db-check" && mount.Name == "db-check"
				if mount.ReadOnly == writable {
					t.Fatalf("unexpected mount permissions on %s: %+v", container.Name, mount)
				}
			}
		}
		slices.Sort(mounts)
		want := map[string][]string{
			"db-check":      {"database", "db-check"},
			"initialize-db": {"authn-ready", "db-check", "migration-database", "role-writer"},
			"kaname":        {"authn", "database", "role-writer"},
		}
		if !slices.Equal(mounts, want[container.Name]) {
			t.Fatalf("unexpected mounts on %s: %v", container.Name, mounts)
		}
	}
	if !slices.ContainsFunc(pod.Volumes, func(v corev1.Volume) bool {
		return v.Name == "authn-ready" && v.Secret != nil && v.Secret.SecretName == "keys" &&
			reflect.DeepEqual(v.Secret.Items, []corev1.KeyToPath{{Key: "ready-installation", Path: "ready"}})
	}) {
		t.Fatal("the migration gate must expose only the non-secret readiness marker")
	}
	w.database.Runtime = databaseSecret("replaced")
	if deployment.Spec.Template.Annotations[revisionAnnotation] == w.deployment(&corev1.ConfigMap{}).Spec.Template.Annotations[revisionAnnotation] {
		t.Fatal("new runtime credentials must invalidate previous check results")
	}
}

func testRun(objects ...client.Object) *installationRun {
	i := newDatabaseTestInstallation()
	i.UID = "installation"
	i.Spec.Replicas = 2
	c := fake.NewClientBuilder().WithObjects(objects...).Build()
	return &installationRun{Reconciler: &Reconciler{Client: c, Reader: c}, i: i}
}

func TestInventoryPrunesOnlyOwnedLegacyChecksAndWaitsForMigration(t *testing.T) {
	ctx := t.Context()
	s := testRun()
	names := []string{"iam-db-check", "iam-db-check-hash", "iam-db-check-other", "iam-db-check-reused", "iam-migrate-v1"}
	for _, name := range names {
		job := &batchv1.Job{
			TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
			ObjectMeta: metav1.ObjectMeta{Namespace: s.i.Namespace, Name: name, UID: types.UID(name),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(s.i, groupVersion.WithKind("KanameInstallation"))}},
		}
		s.status.Inventory = append(s.status.Inventory, inventoryItem(job))
		if name == "iam-db-check-other" {
			job.OwnerReferences[0].UID = "foreign"
		}
		if name == "iam-db-check-reused" {
			job.UID = "new-uid"
		}
		if err := s.Create(ctx, job); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := s.pruneLegacyChecks(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for index, name := range names {
		err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.i.Namespace, Name: name}, &batchv1.Job{})
		if (index < 2 && !apierrors.IsNotFound(err)) || (index >= 2 && err != nil) {
			t.Fatalf("unexpected legacy cleanup for %s: %v", name, err)
		}
	}
	if len(s.status.Inventory) != 1 || s.status.Inventory[0].Name != "iam-migrate-v1" {
		t.Fatalf("unexpected remaining inventory: %#v", s.status.Inventory)
	}
	if job, err := s.activeLegacyMigration(ctx); err != nil || job != "iam-migrate-v1" {
		t.Fatalf("active legacy migration was not protected: %s, %v", job, err)
	}
}

func checkedPod(message string) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{
		Name:  databaseCheckName,
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: message}},
	}}}}
}

func TestKeyGenerationRequiresAuthenticatedFreshDatabase(t *testing.T) {
	ctx := t.Context()
	fresh := checkedPod(`{"user":"runtime","hasSchema":false}`)
	existing := checkedPod(`{"user":"runtime","hasSchema":true}`)
	failed := checkedPod("")
	status := &failed.Status.InitContainerStatuses[0]
	status.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	status.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{ExitCode: 1}
	for _, pods := range [][]corev1.Pod{{fresh, failed}, {failed, fresh}} {
		result := databaseChecks(pods, 2, "runtime")
		if !result.confirmed || result.hasSchema || result.reason != "DatabaseCheckFailed" {
			t.Fatalf("unavailable replica must not block independent checks or report overall readiness: %+v", result)
		}
	}
	for _, tc := range []struct {
		name   string
		pods   []corev1.Pod
		role   string
		reason string
	}{
		{"pending", nil, "", "DatabaseCheckPending"},
		{"crash loop", []corev1.Pod{failed}, "", "DatabaseCheckFailed"},
		{"missing schema bit", []corev1.Pod{checkedPod(`{"user":"runtime"}`)}, "", "DatabaseCheckFailed"},
		{"unexpected identity", []corev1.Pod{fresh}, "different", "UnexpectedRuntimeIdentity"},
		{"different external logins", []corev1.Pod{fresh, checkedPod(`{"user":"other","hasSchema":false}`)}, "", "UnexpectedRuntimeIdentity"},
		{"existing schema", []corev1.Pod{existing}, "", "KeyRecoveryRequired"},
		{"mixed schema", []corev1.Pod{fresh, existing}, "", "KeyRecoveryRequired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testRun()
			_, reason, _, err := s.observeInitialization(ctx, tc.pods, tc.role, true)
			if err != nil || reason != tc.reason || !meta.IsStatusConditionFalse(s.status.Conditions, "MigrationsReady") {
				t.Fatalf("unexpected initialization result: %s %v %#v", reason, err, s.status.Conditions)
			}
			if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.i.Namespace, Name: "iam-authn"}, &corev1.Secret{}); !apierrors.IsNotFound(err) {
				t.Fatalf("check must not create keys: %v", err)
			}
		})
	}
	s := testRun()
	before, generate, err := s.authVolume(ctx)
	if err != nil || !generate || !ptr.Deref(before.Secret.Optional, false) {
		t.Fatalf("check cannot start before key generation: %v", err)
	}
	_, reason, _, err := s.observeInitialization(ctx, []corev1.Pod{fresh}, "runtime", true)
	if err != nil || reason != "DatabaseCheckPending" {
		t.Fatalf("expected one pending replica: %s %v", reason, err)
	}
	after, generate, err := s.authVolume(ctx)
	if err != nil || generate || !reflect.DeepEqual(before, after) {
		t.Fatalf("key generation must not force another rollout: %v", err)
	}
	keys := &corev1.Secret{}
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.i.Namespace, Name: "iam-authn"}, keys); err != nil {
		t.Fatal(err)
	}
	if string(keys.Data["ready-installation"]) != "true" || len(keys.Data[jwksKey]) != 64 || len(keys.Data[factorKey]) != 64 {
		t.Fatal("missing generated keys or marker")
	}
	if err := s.createAuthSecret(ctx); !apierrors.IsAlreadyExists(err) {
		t.Fatalf("must not overwrite existing keys: %v", err)
	}
	if err := s.Delete(ctx, keys); err != nil {
		t.Fatal(err)
	}
	if _, generate, err := s.authVolume(ctx); err == nil || generate {
		t.Fatal("must restore lost keys even during initial rollout")
	}
}

func TestGeneratedSecretFromPreviousReleaseRemainsUntouched(t *testing.T) {
	ctx := t.Context()
	legacy := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kaname", Name: "iam-authn", Annotations: map[string]string{retainedByAnnotation: "installation"}},
		Immutable:  ptr.To(true), Data: map[string][]byte{jwksKey: []byte("existing-jwks"), factorKey: []byte("existing-factor")},
	}
	s := testRun(legacy)
	volume, generate, err := s.authVolume(ctx)
	if err != nil || generate || ptr.Deref(volume.Secret.Optional, false) {
		t.Fatalf("existing keys should remain mandatory: %v", err)
	}
	got := &corev1.Secret{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(legacy), got); err != nil || !reflect.DeepEqual(legacy.Data, got.Data) {
		t.Fatalf("legacy keys were changed: %v", err)
	}
}

func TestDatabaseCheckUsesOnlyLivePodsOfCurrentDeployment(t *testing.T) {
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "kaname", Name: "iam-api", UID: "d"}}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kaname", Name: "iam-api-rs", UID: "rs",
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(d, appsv1.SchemeGroupVersion.WithKind("Deployment"))}}}
	rs.Spec.Template.Annotations = map[string]string{revisionAnnotation: "current"}
	live := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "live", Namespace: "kaname", Labels: map[string]string{instanceLabel: "installation", workloadLabel: "api"},
		Annotations:     map[string]string{revisionAnnotation: "current"},
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))},
	}}
	old, foreign, evicted := live.DeepCopy(), live.DeepCopy(), live.DeepCopy()
	old.Name, old.Annotations[revisionAnnotation] = "old", "previous"
	foreign.Name, foreign.OwnerReferences[0].UID = "foreign", "reused"
	evicted.Name, evicted.Status.Phase = "evicted", corev1.PodFailed
	s := testRun(rs, live, old, foreign, evicted)
	pods, err := s.workloadPods(t.Context(), d, "current")
	if err != nil || len(pods) != 1 || pods[0].Name != "live" {
		t.Fatalf("unexpected current Pods: %v, %v", pods, err)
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
