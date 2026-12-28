// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"reflect"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

const runtimeRefreshTestRole = "kaname_runtime"

var initialRuntimeRefreshID = strings.Repeat("a", 64)

func runtimeRefreshFixture(t *testing.T, alter func(*appsv1.Deployment, *appsv1.ReplicaSet, *corev1.Pod)) (*installationRun, *appsv1.Deployment) {
	t.Helper()
	s := testRun()
	deployment := testDeliveryDeployment(s, testDeliveryImage)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	replicaSet := deliveryTestReplicaSet(deployment, "checking", base, 1)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "checking", Namespace: deployment.Namespace, UID: "checking",
			Labels:          deployment.Spec.Template.Labels,
			Annotations:     map[string]string{revisionAnnotation: base},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(replicaSet, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: databaseCheckName, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
					ExitCode: 0, Message: `{"user":"kaname_runtime","hasSchema":false}`,
				}}},
				{Name: databaseInitName, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
					ExitCode: initialization.RuntimeCheckStaleExitCode,
					Message:  (&initialization.RuntimeCheckStale{ID: initialRuntimeRefreshID}).TerminationMessage(),
				}}},
			},
		},
	}
	if alter != nil {
		alter(deployment, replicaSet, pod)
	}
	s.Reconciler = testRun(deployment, replicaSet, pod).Reconciler
	return s, deployment
}

func TestRuntimeCheckRefreshHandlesConsecutiveTransitionsAndSuppressesReplays(t *testing.T) {
	s, original := runtimeRefreshFixture(t, nil)
	base := original.Spec.Template.Annotations[revisionAnnotation]
	desired := deliveryDesiredTemplate(original)
	if err := s.planDelivery(t.Context(), desired, base); err != nil {
		t.Fatal(err)
	}
	if err := s.planRuntimeCheckRefresh(t.Context(), desired, base, runtimeRefreshTestRole); err != nil {
		t.Fatal(err)
	}
	revision := desired.Spec.Template.Annotations[revisionAnnotation]
	if revision == base || desired.Spec.Template.Annotations[initializerRevisionAnnotation] != base ||
		desired.Spec.Template.Annotations[runtimeCheckRefreshAnnotation] != initialRuntimeRefreshID ||
		desired.UID != original.UID || desired.ResourceVersion == "" ||
		!reflect.DeepEqual(desired.Spec.Template.Spec, original.Spec.Template.Spec) {
		t.Fatal("the replacement must retain the initialization proof, init chain and credentials")
	}
	if err := s.ensure(t.Context(), s.i, desired, false); err != nil {
		t.Fatal(err)
	}
	if pods, err := s.workloadPods(t.Context(), desired, revision); err != nil || len(pods) != 0 {
		t.Fatalf("the pre-refresh Pod is still current: %v, %v", pods, err)
	}
	oldPod := &corev1.Pod{}
	if err := s.Reader.Get(t.Context(), client.ObjectKey{Namespace: desired.Namespace, Name: "checking"}, oldPod); err != nil {
		t.Fatal(err)
	}
	oldSet := &appsv1.ReplicaSet{}
	if err := s.Reader.Get(t.Context(), client.ObjectKey{Namespace: desired.Namespace, Name: "checking"}, oldSet); err != nil {
		t.Fatal(err)
	}
	// A different outcome from an old Pod must not refresh the current template.
	oldPod.Status.InitContainerStatuses[1].State.Terminated.Message = (&initialization.RuntimeCheckStale{ID: strings.Repeat("d", 64)}).TerminationMessage()
	secondID, thirdID := strings.Repeat("b", 64), strings.Repeat("c", 64)
	for _, step := range []struct {
		name, reportedID, recorded string
		rollout                    bool
	}{
		{"retry A to B", initialRuntimeRefreshID, initialRuntimeRefreshID, false},
		{"B to C", secondID, initialRuntimeRefreshID + " " + secondID, true},
		{"replay A to B after B to C", initialRuntimeRefreshID, initialRuntimeRefreshID + " " + secondID, false},
		{"C to D", thirdID, initialRuntimeRefreshID + " " + secondID + " " + thirdID, true},
		{"replay B to C after C to D", secondID, initialRuntimeRefreshID + " " + secondID + " " + thirdID, false},
	} {
		if !t.Run(step.name, func(t *testing.T) {
			currentRevision := desired.Spec.Template.Annotations[revisionAnnotation]
			newSet := deliveryTestReplicaSet(desired, "replacement-"+currentRevision, currentRevision, 1)
			newPod := oldPod.DeepCopy()
			newPod.Name, newPod.UID, newPod.ResourceVersion = newSet.Name, newSet.UID, ""
			newPod.Annotations[revisionAnnotation] = currentRevision
			newPod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(newSet, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
			newPod.Status.InitContainerStatuses[1].State.Terminated.Message = (&initialization.RuntimeCheckStale{ID: step.reportedID}).TerminationMessage()
			restart := testRun(desired, newSet, newPod, oldSet, oldPod)
			restart.i = s.i
			next := deliveryDesiredTemplate(original)
			if err := restart.planRuntimeCheckRefresh(t.Context(), next, base, runtimeRefreshTestRole); err != nil {
				t.Fatal(err)
			}
			nextAnnotations := next.Spec.Template.Annotations
			if (nextAnnotations[revisionAnnotation] != currentRevision) != step.rollout ||
				nextAnnotations[runtimeCheckRefreshAnnotation] != step.recorded ||
				nextAnnotations[initializerRevisionAnnotation] != base ||
				next.UID != desired.UID || next.ResourceVersion == "" ||
				!reflect.DeepEqual(next.Spec.Template.Spec, original.Spec.Template.Spec) {
				t.Fatalf("unexpected replacement template, recorded transitions=%q", nextAnnotations[runtimeCheckRefreshAnnotation])
			}
			if err := restart.ensure(t.Context(), restart.i, next, false); err != nil {
				t.Fatal(err)
			}
			desired = next
		}) {
			return
		}
	}
}

func TestRuntimeCheckRefreshRequiresExactFailureOnACurrentInitializingPod(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*appsv1.Deployment, *appsv1.ReplicaSet, *corev1.Pod)
		want  bool
	}{
		{"waiting to retry", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			init := &pod.Status.InitContainerStatuses[1]
			init.LastTerminationState, init.State = init.State, corev1.ContainerState{
				Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
			}
		}, true},
		{"already trying again", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			init := &pod.Status.InitContainerStatuses[1]
			init.LastTerminationState, init.State = init.State, corev1.ContainerState{
				Running: &corev1.ContainerStateRunning{},
			}
		}, false},
		{"different exit code", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Status.InitContainerStatuses[1].State.Terminated.ExitCode = 1
		}, false},
		{"different termination message", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Status.InitContainerStatuses[1].State.Terminated.Message += " unrelated failure"
		}, false},
		{"missing transition identity", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Status.InitContainerStatuses[1].State.Terminated.Message = initialization.RuntimeCheckStaleMessage
		}, false},
		{"db-check failed", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Status.InitContainerStatuses[0].State.Terminated.ExitCode = 1
		}, false},
		{"unexpected database role", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Status.InitContainerStatuses[0].State.Terminated.Message = `{"user":"another","hasSchema":false}`
		}, false},
		{"ready Pod", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		}, false},
		{"old revision", func(_ *appsv1.Deployment, _ *appsv1.ReplicaSet, pod *corev1.Pod) {
			pod.Annotations[revisionAnnotation] = "old"
		}, false},
		{"replaced ReplicaSet", func(_ *appsv1.Deployment, rs *appsv1.ReplicaSet, _ *corev1.Pod) {
			rs.UID = "replaced"
		}, false},
		{"foreign ReplicaSet", func(_ *appsv1.Deployment, rs *appsv1.ReplicaSet, _ *corev1.Pod) {
			rs.OwnerReferences[0].Name = "another-deployment"
		}, false},
		{"foreign Deployment", func(d *appsv1.Deployment, _ *appsv1.ReplicaSet, _ *corev1.Pod) {
			d.OwnerReferences[0].UID = "foreign"
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, current := runtimeRefreshFixture(t, tc.alter)
			desired := deliveryDesiredTemplate(current)
			base := desired.Spec.Template.Annotations[revisionAnnotation]
			if err := s.planRuntimeCheckRefresh(t.Context(), desired, base, runtimeRefreshTestRole); err != nil {
				t.Fatal(err)
			}
			if refreshed := desired.Spec.Template.Annotations[runtimeCheckRefreshAnnotation] != ""; refreshed != tc.want {
				t.Fatalf("refresh planned: %t, expected %t", refreshed, tc.want)
			}
		})
	}
}

func TestRuntimeCheckRefreshRejectsChangedDeployment(t *testing.T) {
	s, current := runtimeRefreshFixture(t, nil)
	base := current.Spec.Template.Annotations[revisionAnnotation]
	desired := deliveryDesiredTemplate(current)
	if err := s.planRuntimeCheckRefresh(t.Context(), desired, base, runtimeRefreshTestRole); err != nil {
		t.Fatal(err)
	}
	if err := s.Reader.Get(t.Context(), client.ObjectKeyFromObject(current), current); err != nil {
		t.Fatal(err)
	}
	current.Spec.Template.Annotations[revisionAnnotation] = "changed"
	if err := s.Update(t.Context(), current); err != nil {
		t.Fatal(err)
	}
	if err := s.ensure(t.Context(), s.i, desired, false); !apierrors.IsConflict(err) {
		t.Fatalf("the recovery overwrote a Deployment changed after the read: %v", err)
	}
}

func TestRuntimeCheckRefreshDoesNotReuseDeliveryReview(t *testing.T) {
	s, deployment := deliveryHandoffFixtureForEvidence(t, deliveryEvidence{
		State: "pending", deliveryApproval: testDeliveryApproval, ResponseReviewPending: ptr.To(true),
	})
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	desired := deliveryDesiredTemplate(deployment)
	if err := s.planDelivery(t.Context(), desired, base); err != nil {
		t.Fatal(err)
	}
	approval, binding, ok := deliveryTemplateBinding(desired, base)
	if !ok {
		t.Fatal("expected a verified delivery handoff")
	}
	approved := desired.Spec.Template.DeepCopy()
	if err := s.planRuntimeCheckRefresh(t.Context(), desired, base, runtimeRefreshTestRole); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(desired.Spec.Template, *approved) {
		t.Fatal("a delivery approval was carried to another template")
	}
	handoff := binding.Handoff
	handoff.SourceRevision = runtimeCheckRefreshRevision(base, initialRuntimeRefreshID)
	handoff.DeploymentGeneration++
	refreshed := s.deliveryBinding(base, handoff)
	challenge := binding.PreviousProcessesChallenge
	if challenge == "" || refreshed.PreviousProcessesConfirmed(challenge, challenge, approval.Generation, approval.Database) {
		t.Fatal("replacing initialization Pods must invalidate the previous owner confirmation")
	}
}
