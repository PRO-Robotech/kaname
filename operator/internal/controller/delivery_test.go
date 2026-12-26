// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

const testDeliveryGeneration = "251901bc-e3a6-4ae6-b9db-92987205e61f"
const testDeliveryImage = "image-current"

var testDeliveryApproval = deliveryApproval{Generation: testDeliveryGeneration, Database: strings.Repeat("a", 64)}
var nextDeliveryApproval = deliveryApproval{Generation: testDeliveryGeneration, Database: strings.Repeat("b", 64)}

func deliveryTestPod(name, state string, approval deliveryApproval) corev1.Pod {
	return deliveryTestPodWithEvidence(name, deliveryEvidence{State: state, deliveryApproval: approval})
}

func deliveryTestPodWithEvidence(name string, evidence deliveryEvidence) corev1.Pod {
	message, _ := json.Marshal(evidence)
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kaname", UID: types.UID(name), ResourceVersion: "13",
			Labels: map[string]string{instanceLabel: "installation", workloadLabel: "api"}},
		Status: corev1.PodStatus{
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "kaname", ImageID: testDeliveryImage, Ready: true},
			},
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: databaseCheckName, ImageID: testDeliveryImage, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}},
				{Name: databaseInitName, ImageID: testDeliveryImage, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: string(message)}}},
			},
		},
	}
}

func testDeliveryDeployment(s *installationRun, image string) *appsv1.Deployment {
	s.i.Generation = 1
	w := newOwnWorkload()
	w.i, w.image = s.i, image
	deployment := w.deployment(&corev1.ConfigMap{})
	deployment.UID = "deployment"
	deployment.Generation = 1
	deployment.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(s.i, groupVersion.WithKind("KanameInstallation"))}
	return deployment
}

func deliveryDesiredTemplate(deployment *appsv1.Deployment) *appsv1.Deployment {
	desired := deployment.DeepCopy()
	desired.TypeMeta = metav1.TypeMeta{APIVersion: appsv1.SchemeGroupVersion.String(), Kind: "Deployment"}
	desired.ObjectMeta = metav1.ObjectMeta{Name: deployment.Name, Namespace: deployment.Namespace}
	desired.Status = appsv1.DeploymentStatus{}
	return desired
}

func deliveryTestReplicaSet(deployment *appsv1.Deployment, name, revision string, replicas int32) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: deployment.Namespace, UID: types.UID(name), Generation: 1,
			Labels:          maps.Clone(deployment.Spec.Template.Labels),
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
		},
		Spec: appsv1.ReplicaSetSpec{
			Replicas: ptr.To(replicas),
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{revisionAnnotation: revision}}},
		},
		Status: appsv1.ReplicaSetStatus{ObservedGeneration: 1},
	}
}

func deliveryHandoffFixture(t *testing.T) (*installationRun, *appsv1.Deployment) {
	t.Helper()
	return deliveryHandoffFixtureForEvidence(t, deliveryEvidence{State: "pending", deliveryApproval: testDeliveryApproval})
}

func deliveryHandoffFixtureForEvidence(t *testing.T, evidence deliveryEvidence) (*installationRun, *appsv1.Deployment) {
	t.Helper()
	s, deployment := deliverySourceFixture(t, evidence)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	if evidence.needsReview() {
		challenge := expectPreviousProcessesChallenge(t, s, deployment, base)
		setPreviousProcessesProof(t, s, challenge)
		s = restartDeliveryController(t, s)
	}
	pods, err := s.workloadPods(t.Context(), deployment, base)
	if err != nil {
		t.Fatal(err)
	}
	reason, _, err := s.observeDelivery(t.Context(), deployment, base, pods, testDeliveryImage)
	if err != nil || reason != "DeliveryHandoff" || s.status.DeliveryHandoff == nil {
		t.Fatalf("persisting the handoff requires the observed Pod cohort: reason=%q error=%v", reason, err)
	}
	if err := s.writeStatus(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s, deployment
}

func deliverySourceFixture(t *testing.T, evidence deliveryEvidence) (*installationRun, *appsv1.Deployment) {
	t.Helper()
	s := testRun()
	deployment := testDeliveryDeployment(s, testDeliveryImage)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	deployment.Status = appsv1.DeploymentStatus{
		ObservedGeneration: deployment.Generation, Replicas: 2, ReadyReplicas: 2, AvailableReplicas: 2, UpdatedReplicas: 2,
	}
	current := deliveryTestReplicaSet(deployment, "current", base, 2)
	current.Status.Replicas = 2
	archived := deliveryTestReplicaSet(deployment, "archived", "previous-revision", 0)
	first := deliveryTestPodWithEvidence("first", evidence)
	second := deliveryTestPodWithEvidence("second", evidence)
	for _, pod := range []*corev1.Pod{&first, &second} {
		pod.Annotations = map[string]string{revisionAnnotation: base}
		pod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(current, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
	}
	scheme := runtime.NewScheme()
	AddToScheme(scheme)
	for _, install := range []func(*runtime.Scheme) error{appsv1.AddToScheme, corev1.AddToScheme, rbacv1.AddToScheme} {
		if err := install(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&KanameInstallation{}, &appsv1.Deployment{}).
		WithObjects(s.i, deployment, current, archived, &first, &second).Build()
	s.Reconciler = &Reconciler{Client: c, Reader: c}
	s = restartDeliveryController(t, s)
	if err := s.Reader.Get(t.Context(), client.ObjectKeyFromObject(deployment), deployment); err != nil {
		t.Fatal(err)
	}
	return s, deployment
}

func restartDeliveryController(t *testing.T, previous *installationRun) *installationRun {
	t.Helper()
	i := &KanameInstallation{}
	if err := previous.Reader.Get(t.Context(), client.ObjectKeyFromObject(previous.i), i); err != nil {
		t.Fatal(err)
	}
	return &installationRun{Reconciler: previous.Reconciler, i: i, status: i.Status, desired: make(map[string]bool)}
}

func TestDeliveryApprovalAppliesOnceAcrossControllerRestarts(t *testing.T) {
	observed, deployment := deliveryHandoffFixture(t)
	s := restartDeliveryController(t, observed)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	desired := deliveryDesiredTemplate(deployment)
	if err := s.planDelivery(t.Context(), desired, base); err != nil {
		t.Fatal(err)
	}
	if desired.UID != deployment.UID || desired.ResourceVersion != deployment.ResourceVersion || desired.ResourceVersion == "" {
		t.Fatal("approval must carry the verified Deployment identity and resource version")
	}
	if err := s.apply(t.Context(), desired); err != nil {
		t.Fatal(err)
	}
	approved := &appsv1.Deployment{}
	if err := s.Reader.Get(t.Context(), client.ObjectKeyFromObject(deployment), approved); err != nil {
		t.Fatal(err)
	}
	if approval, ok := deliveryTemplateApproval(approved, base); !ok || approval != testDeliveryApproval {
		t.Fatal("applying the approval did not write the observed transition")
	}
	// The fake API does not advance Deployment generation on a spec change.
	approved.Generation = deployment.Generation + 1
	if err := s.Update(t.Context(), approved); err != nil {
		t.Fatal(err)
	}
	// A fresh controller process can retain the existing approved rollout while
	// its first Pod initializes. It need not drain the source Pods a second time.
	restarted := restartDeliveryController(t, s)
	next := deliveryDesiredTemplate(deployment)
	if err := restarted.planDelivery(t.Context(), next, base); err != nil {
		t.Fatal(err)
	}
	if next.ResourceVersion != approved.ResourceVersion || !reflect.DeepEqual(next.Spec.Template, approved.Spec.Template) {
		t.Fatal("a restart must preserve only the exact rollout that received approval")
	}
}

func TestDeliveryApprovalRechecksTheObservedWorkload(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *installationRun, *appsv1.Deployment)
	}{
		{name: "old pod reappeared", change: func(t *testing.T, s *installationRun, _ *appsv1.Deployment) {
			pod := deliveryTestPod("previous", "legacy", deliveryApproval{})
			pod.ResourceVersion = ""
			if err := s.Create(t.Context(), &pod); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "old ReplicaSet restored before its Pod", change: func(t *testing.T, s *installationRun, deployment *appsv1.Deployment) {
			if err := s.Create(t.Context(), deliveryTestReplicaSet(deployment, "scaled", "old-revision", 1)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "source Pod was replaced", change: func(t *testing.T, s *installationRun, deployment *appsv1.Deployment) {
			pod := &corev1.Pod{}
			if err := s.Reader.Get(t.Context(), client.ObjectKey{Namespace: deployment.Namespace, Name: "first"}, pod); err != nil {
				t.Fatal(err)
			}
			if err := s.Delete(t.Context(), pod); err != nil {
				t.Fatal(err)
			}
			pod.UID, pod.ResourceVersion = "replacement-pod", ""
			if err := s.Create(t.Context(), pod); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "deployment recreated", change: func(t *testing.T, s *installationRun, deployment *appsv1.Deployment) {
			replacement := deployment.DeepCopy()
			if err := s.Delete(t.Context(), replacement); err != nil {
				t.Fatal(err)
			}
			replacement.UID, replacement.ResourceVersion = "replacement-deployment", ""
			if err := s.Create(t.Context(), replacement); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "deployment generation changed", change: func(t *testing.T, s *installationRun, deployment *appsv1.Deployment) {
			changed := deployment.DeepCopy()
			changed.Generation++
			if err := s.Update(t.Context(), changed); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "installation advanced while reconciling", change: func(t *testing.T, s *installationRun, _ *appsv1.Deployment) {
			latest := s.i.DeepCopyObject().(*KanameInstallation)
			latest.Generation++
			latest.Spec.Image = "another-image"
			if err := s.Update(t.Context(), latest); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous, deployment := deliveryHandoffFixture(t)
			s := restartDeliveryController(t, previous)
			tc.change(t, s, deployment)
			desired := deliveryDesiredTemplate(deployment)
			base := desired.Spec.Template.Annotations[revisionAnnotation]
			if err := s.planDelivery(t.Context(), desired, base); err != nil {
				t.Fatal(err)
			}
			if _, ok := deliveryTemplateApproval(desired, base); ok || s.status.DeliveryHandoff != nil ||
				s.status.DeliveryGeneration != "" || desired.ResourceVersion != "" {
				t.Fatal("an approval must not survive altered handoff evidence")
			}
		})
	}
}

type deliveryApplyRace struct {
	client.Client
	change func()
}

func (c *deliveryApplyRace) Patch(ctx context.Context, object client.Object, patch client.Patch, options ...client.PatchOption) error {
	if _, ok := object.(*appsv1.Deployment); ok && patch.Type() == types.StrategicMergePatchType {
		c.change()
	}
	return c.Client.Patch(ctx, object, patch, options...)
}

func TestDeliveryApprovalCannotPatchAChangedOrMissingDeployment(t *testing.T) {
	for _, removed := range []bool{false, true} {
		name := "changed after GET"
		if removed {
			name = "deleted after GET"
		}
		t.Run(name, func(t *testing.T) {
			previous, deployment := deliveryHandoffFixture(t)
			s := restartDeliveryController(t, previous)
			desired := deliveryDesiredTemplate(deployment)
			base := desired.Spec.Template.Annotations[revisionAnnotation]
			if err := s.planDelivery(t.Context(), desired, base); err != nil {
				t.Fatal(err)
			}
			underlying := s.Client
			s.Reconciler = &Reconciler{Reader: s.Reader, Client: &deliveryApplyRace{Client: underlying, change: func() {
				var err error
				if removed {
					err = underlying.Delete(t.Context(), deployment)
				} else {
					deployment.Spec.Template.Annotations[revisionAnnotation] = "concurrent-revision"
					err = underlying.Update(t.Context(), deployment)
				}
				if err != nil {
					t.Fatal(err)
				}
			}}}
			err := s.apply(t.Context(), desired)
			current := &appsv1.Deployment{}
			readErr := s.Reader.Get(t.Context(), client.ObjectKeyFromObject(deployment), current)
			if removed {
				if !apierrors.IsNotFound(err) || !apierrors.IsNotFound(readErr) {
					t.Fatalf("approved patch must not create a replacement: patch=%v read=%v", err, readErr)
				}
			} else if !apierrors.IsConflict(err) || readErr != nil || current.Spec.Template.Annotations[revisionAnnotation] != "concurrent-revision" {
				t.Fatalf("approved patch must not overwrite a concurrent rollout: patch=%v read=%v", err, readErr)
			}
			if _, ok := deliveryTemplateApproval(current, base); ok {
				t.Fatal("the rejected patch forwarded its approval")
			}
		})
	}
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
		{name: "missing termination message", reason: "DeliveryEvidencePending", change: func(pod *corev1.Pod, _ *[]client.Object) {
			pod.Status.InitContainerStatuses[1].State.Terminated.Message = ""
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
				(tc.approval != "" && (s.status.DeliveryDatabase != testDeliveryApproval.Database || s.status.DeliveryBaseRevision != base ||
					s.status.DeliveryHandoff == nil || s.status.DeliveryHandoff.DeploymentUID != string(deployment.UID))) {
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
	s, observed := deliveryHandoffFixture(t)
	fresh := deliveryDesiredTemplate(observed)
	base := fresh.Spec.Template.Annotations[revisionAnnotation]
	s = restartDeliveryController(t, s)
	approved := fresh.DeepCopy()
	if err := s.planDelivery(t.Context(), approved, base); err != nil {
		t.Fatal(err)
	}
	check := func(container corev1.Container, want bool) {
		t.Helper()
		if slices.Contains(container.Env, corev1.EnvVar{Name: deliveryGenerationEnv, Value: testDeliveryGeneration}) != want ||
			slices.Contains(container.Env, corev1.EnvVar{Name: deliveryDatabaseEnv, Value: testDeliveryApproval.Database}) != want ||
			slices.ContainsFunc(container.VolumeMounts, func(mount corev1.VolumeMount) bool {
				return mount.MountPath == deliveryhandoff.APIMount
			}) != want {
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
	if !reflect.DeepEqual(rollback.Spec.Template, wantRollback.Spec.Template) || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" ||
		s.status.DeliveryHandoff != nil {
		t.Fatal("a new image revision must drop the outstanding approval")
	}
}

func TestDeliveryApprovalConsumedWithoutAnotherRollout(t *testing.T) {
	s := testRun()
	fresh := testDeliveryDeployment(s, testDeliveryImage)
	base := fresh.Spec.Template.Annotations[revisionAnnotation]
	s.status.DeliveryGeneration, s.status.DeliveryDatabase, s.status.DeliveryBaseRevision = testDeliveryGeneration, testDeliveryApproval.Database, base
	approved := fresh.DeepCopy()
	testDeliveryApproval.render(approved, s.deliveryBinding(base, DeliveryHandoff{DeploymentUID: string(fresh.UID)}))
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
	testDeliveryApproval.render(previous, s.deliveryBinding(base, DeliveryHandoff{DeploymentUID: string(previous.UID)}))
	reason, _, err := s.observeDelivery(t.Context(), previous, base, []corev1.Pod{first, second}, testDeliveryImage)
	if err != nil || reason != "DeliveryDraining" || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" || s.status.DeliveryHandoff != nil {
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
	next.i.Generation = s.i.Generation
	next.status = s.status
	reason, _, err = next.observeDelivery(t.Context(), refreshed, base, []corev1.Pod{nextFirst, second}, testDeliveryImage)
	if err != nil || reason != "DeliveryHandoff" || next.status.DeliveryGeneration != testDeliveryGeneration ||
		next.status.DeliveryDatabase != nextDeliveryApproval.Database {
		t.Fatalf("consistent evidence should approve the new database only after the drain check: reason=%q error=%v", reason, err)
	}
}

func TestMixedDeliveryResultsRefreshAfterPauseOrRestore(t *testing.T) {
	for _, tc := range []struct {
		name, state, reason string
		binding             deliveryApproval
	}{
		{name: "owner paused during replacement", state: "paused", reason: "DeliveryPaused", binding: nextDeliveryApproval},
		{name: "restored leased generation", state: "leased", reason: "DeliveryEvidencePending", binding: deliveryApproval{
			Generation: "bbcd6bbd-c3eb-4ec7-bf20-0d21496a22f6", Database: nextDeliveryApproval.Database,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := deliveryTestPod("first", "leased", testDeliveryApproval)
			second := deliveryTestPod("second", tc.state, tc.binding)
			s := testRun(&first, &second)
			fresh := testDeliveryDeployment(s, testDeliveryImage)
			base := fresh.Spec.Template.Annotations[revisionAnnotation]
			reason, _, err := s.observeDelivery(t.Context(), fresh, base, []corev1.Pod{first, second}, testDeliveryImage)
			if err != nil || reason != tc.reason || s.status.DeliveryRefresh == "" || s.status.DeliveryHandoff != nil {
				t.Fatalf("mixed init evidence needs an unapproved refresh: reason=%q error=%v", reason, err)
			}
			if err := s.planDelivery(t.Context(), fresh, base); err != nil {
				t.Fatal(err)
			}
			if _, ok := deliveryTemplateApproval(fresh, base); ok || fresh.Spec.Template.Annotations[revisionAnnotation] == base {
				t.Fatal("refresh must replace stale evidence without authorizing delivery")
			}
		})
	}
}
