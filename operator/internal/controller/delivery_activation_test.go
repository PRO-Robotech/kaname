// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

func deliveryActivationFixture(t *testing.T) (*installationRun, *appsv1.Deployment, deliveryhandoff.Binding, deliveryhandoff.Request) {
	t.Helper()
	return deliveryActivationFixtureForEvidence(t, deliveryEvidence{State: "pending", deliveryApproval: testDeliveryApproval})
}

func deliveryActivationFixtureForEvidence(t *testing.T, evidence deliveryEvidence) (*installationRun, *appsv1.Deployment, deliveryhandoff.Binding, deliveryhandoff.Request) {
	t.Helper()
	s, source := deliveryHandoffFixtureForEvidence(t, evidence)
	approved := deliveryDesiredTemplate(source)
	base := source.Spec.Template.Annotations[revisionAnnotation]
	if err := s.planDelivery(t.Context(), approved, base); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(t.Context(), approved); err != nil {
		t.Fatal(err)
	}
	approved.Generation = source.Generation + 1 // The fake API does not increment generations.
	if err := s.Update(t.Context(), approved); err != nil {
		t.Fatal(err)
	}
	_, binding, ok := deliveryTemplateBinding(approved, base)
	if !ok {
		t.Fatal("approved Deployment has no delivery binding")
	}
	rs := deliveryTestReplicaSet(approved, "activation", binding.Revision, 1)
	if err := s.Create(t.Context(), rs); err != nil {
		t.Fatal(err)
	}
	pod := deliveryTestPod("initializer", "pending", testDeliveryApproval)
	pod.ResourceVersion = ""
	pod.Status = corev1.PodStatus{Phase: corev1.PodPending}
	pod.Annotations = map[string]string{revisionAnnotation: binding.Revision}
	pod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
	if err := s.Create(t.Context(), &pod); err != nil {
		t.Fatal(err)
	}
	return s, approved, binding, deliveryhandoff.Request{
		Nonce: strings.Repeat("a", 32), PodName: pod.Name, PodUID: string(pod.UID), Revision: binding.Revision,
	}
}

func TestDeliveryActivationRespondsToAnExactFreshRequest(t *testing.T) {
	s, _, binding, request := deliveryActivationFixture(t)
	ctx := t.Context()
	if err := s.apply(ctx, deliveryActivationResources(binding, nil)...); err != nil {
		t.Fatal(err)
	}
	intent := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: binding.Namespace, Name: binding.RequestName()}
	if err := s.Get(ctx, key, intent); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	intent.Data = map[string]string{deliveryhandoff.RequestKey: string(data)}
	if err := s.Update(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if err := s.observeDeliveryActivation(ctx, binding, testDeliveryApproval); err != nil {
		t.Fatal(err)
	}
	decision := s.status.DeliveryActivation
	if decision == nil || !decision.Approved() || decision.Request != request {
		t.Fatalf("the current challenge must approve the matching cohort: %+v", decision)
	}
	role := &rbacv1.Role{}
	if err := s.Get(ctx, key, role); err != nil {
		t.Fatal(err)
	}
	wantNames := [][]string{{binding.Installation}, {binding.DeploymentName()}, {binding.RequestName()},
		{"first", "initializer", "second"}, {"activation", "archived", "current"}}
	if len(role.Rules) != len(wantNames) {
		t.Fatalf("unexpected activation RBAC: %+v", role.Rules)
	}
	for i, rule := range role.Rules {
		wantVerb := "get"
		if i == 2 {
			wantVerb = "patch"
		}
		if !reflect.DeepEqual(rule.ResourceNames, wantNames[i]) || !reflect.DeepEqual(rule.Verbs, []string{wantVerb}) {
			t.Fatalf("activation RBAC must bind one verb to the observed resources: %+v", rule)
		}
	}
}

func TestDeliveryActivationRefusesChangesAfterDeploymentPatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *installationRun, *appsv1.Deployment, deliveryhandoff.Request)
	}{
		{name: "deployment spec changed", change: func(t *testing.T, s *installationRun, d *appsv1.Deployment, _ deliveryhandoff.Request) {
			d.Generation++
			if err := s.Update(t.Context(), d); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "deployment deleted", change: func(t *testing.T, s *installationRun, d *appsv1.Deployment, _ deliveryhandoff.Request) {
			if err := s.Delete(t.Context(), d); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "deployment UID replaced", change: func(t *testing.T, s *installationRun, d *appsv1.Deployment, _ deliveryhandoff.Request) {
			if err := s.Delete(t.Context(), d); err != nil {
				t.Fatal(err)
			}
			d.ResourceVersion, d.UID = "", "new-deployment"
			if err := s.Create(t.Context(), d); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "installation restarted", change: func(t *testing.T, s *installationRun, _ *appsv1.Deployment, _ deliveryhandoff.Request) {
			i := s.i.DeepCopyObject().(*KanameInstallation)
			i.Spec.RestartToken = "a new token"
			if err := s.Update(t.Context(), i); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "source pod replaced", change: func(t *testing.T, s *installationRun, d *appsv1.Deployment, _ deliveryhandoff.Request) {
			replaceDeliveryActivationPod(t, s, d.Namespace, "first")
		}},
		{name: "initializing pod replaced", change: func(t *testing.T, s *installationRun, d *appsv1.Deployment, request deliveryhandoff.Request) {
			replaceDeliveryActivationPod(t, s, d.Namespace, request.PodName)
		}},
		{name: "an earlier ReplicaSet revived", change: func(t *testing.T, s *installationRun, d *appsv1.Deployment, _ deliveryhandoff.Request) {
			if err := s.Create(t.Context(), deliveryTestReplicaSet(d, "previous", "older", 1)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, deployment, binding, request := deliveryActivationFixture(t)
			tc.change(t, s, deployment, request)
			decision, err := s.deliveryActivationSnapshot(t.Context(), binding, testDeliveryApproval, request)
			if err != nil || decision.Approved() || decision.Request != request {
				t.Fatalf("the earlier Deployment approval must not authorize this request: decision=%+v err=%v", decision, err)
			}
		})
	}
}

func replaceDeliveryActivationPod(t *testing.T, s *installationRun, namespace, name string) {
	t.Helper()
	pod := &corev1.Pod{}
	ctx := t.Context()
	if err := s.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, pod); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, pod); err != nil {
		t.Fatal(err)
	}
	pod.UID, pod.ResourceVersion = "replacement", ""
	if err := s.Create(ctx, pod); err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryReexaminesACompletedRolloutThatDidNotActivate(t *testing.T) {
	first := deliveryTestPod("first", "pending", testDeliveryApproval)
	second := deliveryTestPod("second", "pending", testDeliveryApproval)
	s := testRun(&first, &second)
	deployment := testDeliveryDeployment(s, testDeliveryImage)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	previous := DeliveryHandoff{
		InstallationGeneration: s.i.Generation, DeploymentUID: string(deployment.UID), DeploymentGeneration: deployment.Generation,
		SourceRevision: base, SourcePods: "previous",
	}
	binding := s.deliveryBinding(base, previous)
	testDeliveryApproval.render(deployment, binding)
	deployment.Generation++
	s.status.DeliveryBaseRevision = base
	s.status.DeliveryGeneration, s.status.DeliveryDatabase = testDeliveryApproval.Generation, testDeliveryApproval.Database
	s.status.DeliveryHandoff = &previous
	s.status.DeliveryActivation = &deliveryhandoff.Decision{Request: deliveryhandoff.Request{Nonce: "previous"}}
	pods := []corev1.Pod{first, second}
	reason, _, err := s.observeDelivery(t.Context(), deployment, base, pods, testDeliveryImage)
	got := s.status.DeliveryHandoff
	if err != nil || reason != "DeliveryHandoff" || got == nil || got.DeploymentGeneration != deployment.Generation ||
		got.SourceRevision != deployment.Spec.Template.Annotations[revisionAnnotation] || got.SourcePods != deliveryPodCohort(pods, false) ||
		s.status.DeliveryActivation != nil {
		t.Fatalf("pending rollout must get a fresh examination instead of retaining its attempt: handoff=%+v reason=%q err=%v", got, reason, err)
	}
	if testDeliveryApproval.revision(s.deliveryBinding(base, *got)) == testDeliveryApproval.revision(binding) {
		t.Fatal("the next examination must create a different activation revision")
	}
}

func TestResponseReviewActivationUsesFreshPhysicalPods(t *testing.T) {
	for _, state := range []string{"leased", "pending"} {
		t.Run(state, func(t *testing.T) {
			s, deployment, binding, request := deliveryActivationFixtureForEvidence(t, deliveryEvidence{
				State: state, ResponseReviewPending: ptr.To(true), deliveryApproval: testDeliveryApproval,
			})
			ctx := t.Context()
			decision, err := s.deliveryActivationSnapshot(ctx, binding, testDeliveryApproval, request)
			if err != nil || !decision.Approved() {
				t.Fatalf("the response review must obtain fresh approval: %+v, %v", decision, err)
			}
			setPreviousProcessesProof(t, s, "")
			decision, err = s.deliveryActivationSnapshot(ctx, binding, testDeliveryApproval, request)
			if err != nil || decision.Approved() {
				t.Fatalf("revoking owner proof must deny activation after the approved roll: %+v, %v", decision, err)
			}
			setPreviousProcessesProof(t, s, binding.PreviousProcessesChallenge)
			replaceDeliveryActivationPod(t, s, deployment.Namespace, "first")
			decision, err = s.deliveryActivationSnapshot(ctx, binding, testDeliveryApproval, request)
			if err != nil || decision.Approved() {
				t.Fatalf("same-name replacement must invalidate the source cohort: %+v, %v", decision, err)
			}
		})
	}
}
