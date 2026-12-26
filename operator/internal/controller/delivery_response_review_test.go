// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

func TestResponseReviewForceDeletedPodNeedsOwnerConfirmation(t *testing.T) {
	response := deliveryEvidence{State: "leased", ResponseReviewPending: ptr.To(true), deliveryApproval: testDeliveryApproval}
	s, deployment := deliverySourceFixture(t, response)
	ctx := t.Context()
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	retiring := deliveryTestPod("previous-on-unreachable-node", "leased", nextDeliveryApproval)
	retiring.ResourceVersion = ""
	if err := s.Create(ctx, &retiring); err != nil {
		t.Fatal(err)
	}
	pods, err := s.workloadPods(ctx, deployment, base)
	if err != nil {
		t.Fatal(err)
	}
	reason, _, err := s.observeDelivery(ctx, deployment, base, pods, testDeliveryImage)
	if err != nil || reason != "DeliveryDraining" || s.status.PreviousProcessesChallenge != "" ||
		s.status.DeliveryHandoff != nil || !meta.IsStatusConditionTrue(s.status.Conditions, "DeliveryReady") {
		t.Fatalf("previous Pod must block cleanup while leased delivery stays ready: %q %v", reason, err)
	}
	if err := s.Delete(ctx, &retiring, client.GracePeriodSeconds(0)); err != nil {
		t.Fatal(err)
	}
	challenge := expectPreviousProcessesChallenge(t, s, deployment, base)
	if !meta.IsStatusConditionTrue(s.status.Conditions, "DeliveryReady") {
		t.Fatal("leased delivery must stay ready after forced deletion")
	}
	desired := deliveryDesiredTemplate(deployment)
	if err := s.planDelivery(ctx, desired, base); err != nil {
		t.Fatal(err)
	}
	if _, ok := deliveryTemplateApproval(desired, base); ok {
		t.Fatal("deleting the Pod object must not allow an approved rollout")
	}

	setPreviousProcessesProof(t, s, "wrong-proof")
	s = restartDeliveryController(t, s)
	if got := expectPreviousProcessesChallenge(t, s, deployment, base); got != challenge {
		t.Fatal("waiting for the owner must retain the challenge for this cohort")
	}
	setPreviousProcessesProof(t, s, challenge)
	// The reconciliation snapshot predates this annotation update.
	reason, _, err = s.observeDelivery(ctx, deployment, base, pods, testDeliveryImage)
	handoff := s.status.DeliveryHandoff
	if err != nil || reason != "DeliveryHandoff" || handoff == nil || handoff.PreviousProcessesChallenge != challenge ||
		s.status.DeliveryGeneration != response.Generation || s.status.DeliveryDatabase != response.Database ||
		!meta.IsStatusConditionTrue(s.status.Conditions, "DeliveryReady") {
		t.Fatalf("the live confirmation must enable only the matching approval: %q %v", reason, err)
	}
}

func TestResponseReviewReissuesChallengeAfterPause(t *testing.T) {
	response := deliveryEvidence{State: "pending", ResponseReviewPending: ptr.To(true), deliveryApproval: testDeliveryApproval}
	s, deployment := deliveryHandoffFixtureForEvidence(t, response)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	previous := s.status.PreviousProcessesChallenge
	response.State = "paused"
	setResponseReviewEvidence(t, s, response)
	pods, err := s.workloadPods(t.Context(), deployment, base)
	if err != nil {
		t.Fatal(err)
	}
	reason, _, err := s.observeDelivery(t.Context(), deployment, base, pods, testDeliveryImage)
	if err != nil || reason != "DeliveryPaused" || s.status.DeliveryHandoff != nil || s.status.PreviousProcessesChallenge != "" {
		t.Fatalf("pause must invalidate the handoff and confirmation: %q %v", reason, err)
	}
	if err := s.writeStatus(t.Context()); err != nil {
		t.Fatal(err)
	}

	response.State = "pending"
	response.deliveryApproval = deliveryApproval{Generation: "bbcd6bbd-c3eb-4ec7-bf20-0d21496a22f6", Database: nextDeliveryApproval.Database}
	setResponseReviewEvidence(t, s, response)
	if got := expectPreviousProcessesChallenge(t, s, deployment, base); got == previous {
		t.Fatal("the earlier owner proof must not authorize resumption")
	}
}

func TestResponseReviewRejectsStaleApprovalBeforeRollout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *installationRun, *appsv1.Deployment)
	}{
		{name: "owner proof changed", change: func(t *testing.T, s *installationRun, _ *appsv1.Deployment) {
			setPreviousProcessesProof(t, s, "another-proof")
		}},
		{name: "owner proof removed", change: func(t *testing.T, s *installationRun, _ *appsv1.Deployment) {
			setPreviousProcessesProof(t, s, "")
		}},
		{name: "database identity or row version changed", change: func(t *testing.T, s *installationRun, _ *appsv1.Deployment) {
			setResponseReviewEvidence(t, s, deliveryEvidence{
				State: "leased", ResponseReviewPending: ptr.To(true), deliveryApproval: nextDeliveryApproval,
			})
		}},
		{name: "source cohort changed", change: func(t *testing.T, s *installationRun, deployment *appsv1.Deployment) {
			replaceDeliveryActivationPod(t, s, deployment.Namespace, "first")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := deliveryEvidence{State: "leased", ResponseReviewPending: ptr.To(true), deliveryApproval: testDeliveryApproval}
			s, deployment := deliveryHandoffFixtureForEvidence(t, response)
			previous := s.status.PreviousProcessesChallenge
			tc.change(t, s, deployment)
			base := deployment.Spec.Template.Annotations[revisionAnnotation]
			desired := deliveryDesiredTemplate(deployment)
			if err := s.planDelivery(t.Context(), desired, base); err != nil {
				t.Fatal(err)
			}
			if _, ok := deliveryTemplateApproval(desired, base); ok || s.status.DeliveryHandoff != nil || s.status.PreviousProcessesChallenge != "" {
				t.Fatal("a changed proof, database or cohort must revoke the previously approved rollout")
			}
			// Even restoring the old annotation does not make the old
			// challenge fit a new approval attempt.
			setPreviousProcessesProof(t, s, previous)
			state := s.status
			s = restartDeliveryController(t, s)
			s.status = state
			if got := expectPreviousProcessesChallenge(t, s, deployment, base); got == previous {
				t.Fatal("an invalidated challenge must be replaced")
			}
		})
	}
}

func TestFreshDatabaseAndLaterRolloutsDoNotRequirePreviousProcessesConfirmation(t *testing.T) {
	fresh := deliveryEvidence{State: "pending", ResponseReviewPending: ptr.To(false), deliveryApproval: testDeliveryApproval}
	s, deployment := deliveryHandoffFixtureForEvidence(t, fresh)
	if s.status.PreviousProcessesChallenge != "" || s.status.DeliveryHandoff.PreviousProcessesChallenge != "" {
		t.Fatal("fresh delivery must keep its automatic handoff")
	}
	fresh.State = "leased"
	setResponseReviewEvidence(t, s, fresh)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	pods, err := s.workloadPods(t.Context(), deployment, base)
	if err != nil {
		t.Fatal(err)
	}
	reason, _, err := s.observeDelivery(t.Context(), deployment, base, pods, testDeliveryImage)
	if err != nil || reason != "" || s.status.PreviousProcessesChallenge != "" || s.status.DeliveryHandoff != nil ||
		!meta.IsStatusConditionTrue(s.status.Conditions, "DeliveryReady") {
		t.Fatalf("leased delivery on a current schema must settle without a challenge: %q %v", reason, err)
	}
}

func expectPreviousProcessesChallenge(t *testing.T, s *installationRun, deployment *appsv1.Deployment, base string) string {
	t.Helper()
	pods, err := s.workloadPods(t.Context(), deployment, deployment.Spec.Template.Annotations[revisionAnnotation])
	if err != nil {
		t.Fatal(err)
	}
	reason, _, err := s.observeDelivery(t.Context(), deployment, base, pods, testDeliveryImage)
	challenge := s.status.PreviousProcessesChallenge
	if err != nil || reason != "PreviousProcessesUnconfirmed" || challenge == "" ||
		s.status.DeliveryHandoff != nil || s.status.DeliveryGeneration != "" || s.status.DeliveryDatabase != "" {
		t.Fatalf("expected an unapproved challenge, got reason=%q status=%+v err=%v", reason, s.status, err)
	}
	if err := s.writeStatus(t.Context()); err != nil {
		t.Fatal(err)
	}
	return challenge
}

func setPreviousProcessesProof(t *testing.T, s *installationRun, value string) {
	t.Helper()
	i := &KanameInstallation{}
	if err := s.Reader.Get(t.Context(), client.ObjectKeyFromObject(s.i), i); err != nil {
		t.Fatal(err)
	}
	if i.Annotations == nil {
		i.Annotations = make(map[string]string)
	}
	if value == "" {
		delete(i.Annotations, deliveryhandoff.PreviousProcessesAnnotation)
	} else {
		i.Annotations[deliveryhandoff.PreviousProcessesAnnotation] = value
	}
	if err := s.Update(t.Context(), i); err != nil {
		t.Fatal(err)
	}
}

func setResponseReviewEvidence(t *testing.T, s *installationRun, evidence deliveryEvidence) {
	t.Helper()
	template := deliveryTestPodWithEvidence("", evidence)
	for _, name := range []string{"first", "second"} {
		pod := &corev1.Pod{}
		if err := s.Reader.Get(t.Context(), client.ObjectKey{Namespace: s.i.Namespace, Name: name}, pod); err != nil {
			t.Fatal(err)
		}
		pod.Status = template.Status
		if err := s.Status().Update(t.Context(), pod); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResponseReviewRequiresMatchingDatabaseAcrossActivePods(t *testing.T) {
	initial := deliveryEvidence{State: "leased", ResponseReviewPending: ptr.To(true), deliveryApproval: testDeliveryApproval}
	restored := initial
	restored.deliveryApproval = nextDeliveryApproval
	first := deliveryTestPodWithEvidence("first", initial)
	second := deliveryTestPodWithEvidence("second", restored)
	s := testRun(&first, &second)
	deployment := testDeliveryDeployment(s, testDeliveryImage)
	base := deployment.Spec.Template.Annotations[revisionAnnotation]
	reason, _, err := s.observeDelivery(t.Context(), deployment, base, []corev1.Pod{first, second}, testDeliveryImage)
	if err != nil || reason != "DeliveryEvidencePending" || s.status.DeliveryRefresh == "" || s.status.DeliveryHandoff != nil {
		t.Fatalf("the same delivery generation on different database instances still needs a refreshed census: %q %v", reason, err)
	}
}

func TestResponseReviewProjectsUIDForDatabaseSessions(t *testing.T) {
	s := testRun()
	deployment := testDeliveryDeployment(s, testDeliveryImage)
	pod := deployment.Spec.Template.Spec
	found := make(map[string]bool)
	for _, container := range append(pod.InitContainers, pod.Containers...) {
		for _, env := range container.Env {
			if env.Name == deliveryhandoff.PodUIDEnv && env.ValueFrom != nil &&
				env.ValueFrom.FieldRef != nil && env.ValueFrom.FieldRef.FieldPath == "metadata.uid" {
				found[container.Name] = true
			}
		}
	}
	if len(found) != 2 || !found[databaseCheckName] || !found["kaname"] {
		t.Fatalf("only database check and runtime sessions need the physical Pod UID: %v", found)
	}
}
