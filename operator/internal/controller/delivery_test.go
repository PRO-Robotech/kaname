// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const testDeliveryGeneration = "251901bc-e3a6-4ae6-b9db-92987205e61f"
const testDeliveryImage = "image-current"

var testDeliveryApproval = deliveryApproval{Generation: testDeliveryGeneration, Database: strings.Repeat("a", 64)}
var nextDeliveryApproval = deliveryApproval{Generation: testDeliveryGeneration, Database: strings.Repeat("b", 64)}

func deliveryTestPod(name, state string, approval deliveryApproval) corev1.Pod {
	message, _ := json.Marshal(deliveryEvidence{State: state, deliveryApproval: approval})
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kaname", UID: types.UID(name), ResourceVersion: "13",
			Labels: map[string]string{instanceLabel: "installation", workloadLabel: "api"}},
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: databaseCheckName, ImageID: testDeliveryImage, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}},
				{Name: databaseInitName, ImageID: testDeliveryImage, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: string(message)}}},
			},
		},
	}
}

func testDeliveryDeployment(s *installationRun, image string) *appsv1.Deployment {
	w := newOwnWorkload()
	w.i, w.image = s.i, image
	deployment := w.deployment(&corev1.ConfigMap{})
	deployment.UID = "deployment"
	deployment.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(s.i, groupVersion.WithKind("KanameInstallation"))}
	return deployment
}

func TestDeliveryApprovalRequiresAllCurrentPodsAndNoPriorPods(t *testing.T) {
	for _, tc := range []struct {
		name, reason, approval string
		change                 func(*corev1.Pod, *[]client.Object)
	}{
		{name: "completed mixed-version rollout", reason: "DeliveryHandoff", approval: testDeliveryGeneration},
		{name: "another revision still exists", reason: "DeliveryDraining", change: func(_ *corev1.Pod, all *[]client.Object) {
			old := deliveryTestPod("old", "legacy", deliveryApproval{})
			*all = append(*all, &old)
		}},
		{name: "terminating pod still exists", reason: "DeliveryDraining", change: func(_ *corev1.Pod, all *[]client.Object) {
			old := deliveryTestPod("terminating", "legacy", deliveryApproval{})
			now := metav1.Now()
			old.DeletionTimestamp, old.Finalizers = &now, []string{"fixture"}
			*all = append(*all, &old)
		}},
		{name: "stale Pod snapshot", reason: "DeliveryDraining", change: func(pod *corev1.Pod, all *[]client.Object) {
			newer := pod.DeepCopy()
			newer.ResourceVersion = "14"
			(*all)[1] = newer
		}},
		{name: "stale generation evidence", reason: "DeliveryEvidencePending", change: func(pod *corev1.Pod, _ *[]client.Object) {
			*pod = deliveryTestPod(pod.Name, "pending", deliveryApproval{
				Generation: "bbcd6bbd-c3eb-4ec7-bf20-0d21496a22f6", Database: testDeliveryApproval.Database,
			})
		}},
		{name: "missing database identity", reason: "DeliveryEvidencePending", change: func(pod *corev1.Pod, _ *[]client.Object) {
			*pod = deliveryTestPod(pod.Name, "pending", deliveryApproval{Generation: testDeliveryGeneration})
		}},
		{name: "init image differs from application", reason: "DeliveryEvidencePending", change: func(pod *corev1.Pod, _ *[]client.Object) {
			pod.Status.InitContainerStatuses[1].ImageID = "image-previous"
		}},
		{name: "current Pod is not ready", reason: "DeliveryEvidencePending", change: func(pod *corev1.Pod, _ *[]client.Object) {
			pod.Status.Conditions[0].Status = corev1.ConditionFalse
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := deliveryTestPod("first", "pending", testDeliveryApproval)
			second := deliveryTestPod("second", "pending", testDeliveryApproval)
			all := []client.Object{&first, &second}
			if tc.change != nil {
				tc.change(&second, &all)
			}
			s := testRun(all...)
			deployment := testDeliveryDeployment(s, testDeliveryImage)
			base := deployment.Spec.Template.Annotations[revisionAnnotation]
			reason, _, err := s.observeDelivery(t.Context(), deployment, base, []corev1.Pod{first, second}, testDeliveryImage)
			if err != nil || reason != tc.reason || s.status.DeliveryGeneration != tc.approval ||
				(tc.approval != "" && (s.status.DeliveryDatabase != testDeliveryApproval.Database || s.status.DeliveryBaseRevision != base)) {
				t.Fatalf("unexpected delivery approval or outcome: reason=%q error=%v", reason, err)
			}
			if meta.IsStatusConditionTrue(s.status.Conditions, "DeliveryReady") {
				t.Fatal("pending handoff must keep the installation unready")
			}
		})
	}
}

func TestDeliveryFreshRecoveryAndMaintenanceDoNotApproveNewRollout(t *testing.T) {
	for _, tc := range []struct {
		name, state, reason string
		stale, ready        bool
	}{
		{name: "fresh", state: "leased", ready: true},
		{name: "restored leased database", state: "leased", stale: true, ready: true},
		{name: "paused maintenance", state: "paused", reason: "DeliveryPaused"},
		{name: "paused maintenance with stale status", state: "paused", stale: true, reason: "DeliveryPaused"},
		{name: "legacy with stale status", state: "legacy", stale: true, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := testDeliveryApproval
			if tc.state == "legacy" {
				binding = deliveryApproval{}
			}
			first := deliveryTestPod("first", tc.state, binding)
			second := deliveryTestPod("second", tc.state, binding)
			s := testRun(&first, &second)
			deployment := testDeliveryDeployment(s, testDeliveryImage)
			base := deployment.Spec.Template.Annotations[revisionAnnotation]
			if tc.stale {
				s.status.DeliveryGeneration, s.status.DeliveryDatabase = testDeliveryGeneration, testDeliveryApproval.Database
				s.status.DeliveryBaseRevision, s.status.DeliveryReceipt = base, "stale"
			}
			reason, _, err := s.observeDelivery(t.Context(), deployment, base, []corev1.Pod{first, second}, testDeliveryImage)
			if err != nil || reason != tc.reason || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" ||
				s.status.DeliveryBaseRevision != "" || s.status.DeliveryReceipt != "" ||
				meta.IsStatusConditionTrue(s.status.Conditions, "DeliveryReady") != tc.ready {
				t.Fatalf("unexpected state after observing %s: reason=%q error=%v", tc.state, reason, err)
			}
		})
	}
}

func TestDeliveryApprovalOnlyChangesTheInitializationTemplate(t *testing.T) {
	s := testRun()
	fresh := testDeliveryDeployment(s, testDeliveryImage)
	base := fresh.Spec.Template.Annotations[revisionAnnotation]
	s.status.DeliveryGeneration, s.status.DeliveryDatabase, s.status.DeliveryBaseRevision = testDeliveryGeneration, testDeliveryApproval.Database, base
	approved := fresh.DeepCopy()
	if err := s.planDelivery(t.Context(), approved, base); err != nil {
		t.Fatal(err)
	}
	check := func(container corev1.Container, want bool) {
		t.Helper()
		if slices.Contains(container.Env, corev1.EnvVar{Name: deliveryGenerationEnv, Value: testDeliveryGeneration}) != want ||
			slices.Contains(container.Env, corev1.EnvVar{Name: deliveryDatabaseEnv, Value: testDeliveryApproval.Database}) != want {
			t.Fatalf("unexpected delivery approval in %s", container.Name)
		}
	}
	for _, container := range fresh.Spec.Template.Spec.InitContainers {
		check(container, false)
	}
	for _, container := range approved.Spec.Template.Spec.InitContainers {
		check(container, container.Name == databaseInitName)
	}
	for _, container := range approved.Spec.Template.Spec.Containers {
		check(container, false)
	}
	if approved.Spec.Template.Annotations[revisionAnnotation] == fresh.Spec.Template.Annotations[revisionAnnotation] {
		t.Fatal("approval must roll the Deployment through initialization")
	}
	rollback := testDeliveryDeployment(s, "image-previous")
	wantRollback := rollback.DeepCopy()
	if err := s.planDelivery(t.Context(), rollback, rollback.Spec.Template.Annotations[revisionAnnotation]); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rollback.Spec.Template, wantRollback.Spec.Template) || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" {
		t.Fatal("a new image revision must drop the outstanding approval")
	}
}

func TestDeliveryApprovalConsumedWithoutAnotherRollout(t *testing.T) {
	s := testRun()
	fresh := testDeliveryDeployment(s, testDeliveryImage)
	base := fresh.Spec.Template.Annotations[revisionAnnotation]
	s.status.DeliveryGeneration, s.status.DeliveryDatabase, s.status.DeliveryBaseRevision = testDeliveryGeneration, testDeliveryApproval.Database, base
	approved := fresh.DeepCopy()
	if err := s.planDelivery(t.Context(), approved, base); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(t.Context(), approved); err != nil {
		t.Fatal(err)
	}
	// Each Pod reports leased, even if a primary change followed activation.
	pods := []corev1.Pod{deliveryTestPod("first", "leased", testDeliveryApproval), deliveryTestPod("second", "leased", nextDeliveryApproval)}
	reason, _, err := s.observeDelivery(t.Context(), approved, base, pods, testDeliveryImage)
	if err != nil || reason != "" || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" ||
		s.status.DeliveryBaseRevision != "" || s.status.DeliveryRefresh != "" || s.status.DeliveryReceipt == "" {
		t.Fatalf("leased delivery must consume the approval: reason=%q error=%v", reason, err)
	}
	unchanged := fresh.DeepCopy()
	if err := s.planDelivery(t.Context(), unchanged, base); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(unchanged.Spec.Template, approved.Spec.Template) {
		t.Fatal("consuming the approval must leave the current Pod template intact")
	}
	for _, tc := range []struct {
		name   string
		change func(*appsv1.Deployment, *appsv1.Deployment)
	}{
		{name: "new image", change: func(desired, _ *appsv1.Deployment) {
			*desired = *testDeliveryDeployment(s, "image-previous")
		}},
		{name: "recreated Deployment", change: func(_, existing *appsv1.Deployment) {
			existing.UID = "replacement-deployment"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			desired, existing := fresh.DeepCopy(), approved.DeepCopy()
			tc.change(desired, existing)
			next := testRun(existing)
			next.status = s.status
			want := desired.Spec.Template.DeepCopy()
			if err := next.planDelivery(t.Context(), desired, want.Annotations[revisionAnnotation]); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(&desired.Spec.Template, want) || next.status.DeliveryReceipt != "" {
				t.Fatal("a spent approval must not be carried into a different Deployment or template")
			}
		})
	}
}

func TestDeliveryRequiresDrainBeforeReplacingAnApproval(t *testing.T) {
	first := deliveryTestPod("first", "pending", nextDeliveryApproval)
	second := deliveryTestPod("second", "pending", nextDeliveryApproval)
	terminating := deliveryTestPod("terminating", "legacy", deliveryApproval{})
	now := metav1.Now()
	terminating.DeletionTimestamp, terminating.Finalizers = &now, []string{"fixture"}
	s := testRun(&first, &second, &terminating)
	previous := testDeliveryDeployment(s, testDeliveryImage)
	base := previous.Spec.Template.Annotations[revisionAnnotation]
	s.status.DeliveryGeneration, s.status.DeliveryDatabase, s.status.DeliveryBaseRevision = testDeliveryGeneration, testDeliveryApproval.Database, base
	if err := s.planDelivery(t.Context(), previous, base); err != nil {
		t.Fatal(err)
	}
	reason, _, err := s.observeDelivery(t.Context(), previous, base, []corev1.Pod{first, second}, testDeliveryImage)
	if err != nil || reason != "DeliveryDraining" || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" {
		t.Fatalf("a database replacement must retire the old approval and repeat the drain check: reason=%q error=%v", reason, err)
	}
	unapproved := testDeliveryDeployment(s, testDeliveryImage)
	if err := s.planDelivery(t.Context(), unapproved, base); err != nil {
		t.Fatal(err)
	}
	if _, ok := deliveryTemplateApproval(unapproved, base); ok {
		t.Fatal("a terminating Pod must prevent approval for the replacement database")
	}
}

func TestMixedPendingDeliveryRefreshesOncePerDatabaseChange(t *testing.T) {
	first := deliveryTestPod("first", "pending", testDeliveryApproval)
	second := deliveryTestPod("second", "pending", nextDeliveryApproval)
	s := testRun(&first, &second)
	fresh := testDeliveryDeployment(s, testDeliveryImage)
	base := fresh.Spec.Template.Annotations[revisionAnnotation]
	s.status.DeliveryGeneration, s.status.DeliveryDatabase, s.status.DeliveryBaseRevision = testDeliveryGeneration, testDeliveryApproval.Database, base
	mixed := []corev1.Pod{first, second}
	reason, _, err := s.observeDelivery(t.Context(), fresh, base, mixed, testDeliveryImage)
	if err != nil || reason != "DeliveryEvidencePending" || s.status.DeliveryGeneration != "" ||
		s.status.DeliveryDatabase != "" || s.status.DeliveryRefresh == "" {
		t.Fatalf("mixed pending evidence should remove the approval and refresh: reason=%q error=%v", reason, err)
	}
	refreshed := fresh.DeepCopy()
	if err := s.planDelivery(t.Context(), refreshed, base); err != nil {
		t.Fatal(err)
	}
	if refreshed.Spec.Template.Annotations[revisionAnnotation] == base {
		t.Fatal("a fresh template is needed to replace immutable init results")
	}
	if _, ok := deliveryTemplateApproval(refreshed, base); ok {
		t.Fatal("refresh must not grant approval")
	}
	saved := s.status.DeliveryRefresh
	slices.Reverse(mixed)
	reason, _, err = s.observeDelivery(t.Context(), refreshed, base, mixed, testDeliveryImage)
	if err != nil || reason != "DeliveryEvidencePending" || s.status.DeliveryRefresh != saved {
		t.Fatalf("the same identities must not trigger another refresh: reason=%q error=%v", reason, err)
	}
	t.Run("maintenance after refresh", func(t *testing.T) {
		first := deliveryTestPod("first", "paused", nextDeliveryApproval)
		second := deliveryTestPod("second", "paused", nextDeliveryApproval)
		maintenance := testRun(&first, &second)
		maintenance.status = s.status
		reason, _, err := maintenance.observeDelivery(t.Context(), refreshed, base, []corev1.Pod{first, second}, testDeliveryImage)
		if err != nil || reason != "DeliveryPaused" || maintenance.status.DeliveryGeneration != "" ||
			maintenance.status.DeliveryDatabase != "" || maintenance.status.DeliveryReceipt != "" {
			t.Fatalf("maintenance should stay paused without an approval: reason=%q error=%v", reason, err)
		}
		stable := fresh.DeepCopy()
		if err := maintenance.planDelivery(t.Context(), stable, base); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(stable.Spec.Template, refreshed.Spec.Template) {
			t.Fatal("a pause must not replace an already unapproved refresh template")
		}
	})
	nextFirst := deliveryTestPod("first", "pending", nextDeliveryApproval)
	next := testRun(&nextFirst, &second)
	next.status = s.status
	reason, _, err = next.observeDelivery(t.Context(), refreshed, base, []corev1.Pod{nextFirst, second}, testDeliveryImage)
	if err != nil || reason != "DeliveryHandoff" || next.status.DeliveryGeneration != testDeliveryGeneration ||
		next.status.DeliveryDatabase != nextDeliveryApproval.Database {
		t.Fatalf("consistent evidence should approve the new database only after the drain check: reason=%q error=%v", reason, err)
	}
}
