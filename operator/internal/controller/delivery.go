// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	deliveryGenerationEnv  = "KANAME_DELIVERY_GENERATION"
	deliveryDatabaseEnv    = "KANAME_DELIVERY_DATABASE"
	deliveryBaseAnnotation = "install.kaname.cloud/delivery-base-revision"
)

var deliveryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var deliveryDatabaseHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

type deliveryEvidence struct {
	State string `json:"deliveryState"`
	deliveryApproval
}

type deliveryApproval struct {
	Generation string `json:"deliveryGeneration"`
	Database   string `json:"deliveryDatabase"`
}

func (a deliveryApproval) valid() bool {
	return deliveryUUID.MatchString(a.Generation) && a.Generation != "00000000-0000-0000-0000-000000000000" &&
		deliveryDatabaseHash.MatchString(a.Database)
}

func (a deliveryApproval) revision(base string) string {
	return shortHash(base, "delivery-approval", a)
}

func (a deliveryApproval) render(deployment *appsv1.Deployment, base string) {
	template := &deployment.Spec.Template
	template.Annotations[deliveryBaseAnnotation] = base
	template.Annotations[revisionAnnotation] = a.revision(base)
	for index := range template.Spec.InitContainers {
		init := &template.Spec.InitContainers[index]
		if init.Name == databaseInitName {
			init.Env = append(init.Env, corev1.EnvVar{Name: deliveryGenerationEnv, Value: a.Generation},
				corev1.EnvVar{Name: deliveryDatabaseEnv, Value: a.Database})
		}
	}
}

func deliveryTemplateApproval(deployment *appsv1.Deployment, base string) (deliveryApproval, bool) {
	template := &deployment.Spec.Template
	approval := deliveryApproval{}
	for _, init := range template.Spec.InitContainers {
		if init.Name != databaseInitName {
			continue
		}
		for _, env := range init.Env {
			switch env.Name {
			case deliveryGenerationEnv:
				approval.Generation = env.Value
			case deliveryDatabaseEnv:
				approval.Database = env.Value
			}
		}
	}
	return approval, template.Annotations[deliveryBaseAnnotation] == base && approval.valid() &&
		template.Annotations[revisionAnnotation] == approval.revision(base)
}

func (s *InstallationStatus) clearDeliveryApproval() {
	s.DeliveryGeneration, s.DeliveryDatabase, s.DeliveryBaseRevision, s.DeliveryRefresh = "", "", "", ""
}

func deliveryReceipt(deployment *appsv1.Deployment) string {
	return shortHash(deployment.UID, deployment.Spec.Template.Annotations[revisionAnnotation])
}

func deliveryRefreshRevision(base, refresh string) string {
	return shortHash(base, "delivery-refresh", refresh)
}

func (s *InstallationStatus) settleDelivery(deployment *appsv1.Deployment, base string) {
	s.DeliveryReceipt = ""
	if s.DeliveryBaseRevision == base && s.DeliveryRefresh != "" &&
		deployment.Spec.Template.Annotations[revisionAnnotation] == deliveryRefreshRevision(base, s.DeliveryRefresh) {
		// The refresh template has no approval. Preserve it across a
		// maintenance pause or activation from outside this rollout.
		s.DeliveryGeneration, s.DeliveryDatabase = "", ""
		return
	}
	s.clearDeliveryApproval()
}

func (s *installationRun) planDelivery(ctx context.Context, deployment *appsv1.Deployment, base string) error {
	if s.status.DeliveryBaseRevision != base {
		s.status.clearDeliveryApproval()
	} else {
		approval := deliveryApproval{Generation: s.status.DeliveryGeneration, Database: s.status.DeliveryDatabase}
		if approval.valid() {
			approval.render(deployment, base)
			return nil
		}
		s.status.DeliveryGeneration, s.status.DeliveryDatabase = "", ""
		if s.status.DeliveryRefresh != "" {
			deployment.Spec.Template.Annotations[revisionAnnotation] = deliveryRefreshRevision(base, s.status.DeliveryRefresh)
			return nil
		}
	}
	if s.status.DeliveryReceipt == "" {
		return nil
	}
	// Preserve the exact completed Deployment revision without using its
	// spent approval to create a different template or replace a Deployment.
	current := &appsv1.Deployment{}
	err := s.Reader.Get(ctx, client.ObjectKeyFromObject(deployment), current)
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err == nil && current.UID != "" && owns(s.i, current, false) && current.DeletionTimestamp.IsZero() &&
		deliveryReceipt(current) == s.status.DeliveryReceipt {
		if approval, ok := deliveryTemplateApproval(current, base); ok {
			approval.render(deployment, base)
			return nil
		}
	}
	s.status.DeliveryReceipt = ""
	return nil
}

func podDeliveryEvidence(pod *corev1.Pod, image string) (deliveryEvidence, bool) {
	result, _ := initResult(pod, databaseInitName)
	if result == nil {
		return deliveryEvidence{}, false
	}
	if result.Message == "" {
		// Launchers shipped before the delivery protocol leave no message.
		return deliveryEvidence{State: "legacy"}, true
	}
	var evidence deliveryEvidence
	if json.Unmarshal([]byte(result.Message), &evidence) != nil {
		return deliveryEvidence{}, false
	}
	switch evidence.State {
	case "legacy":
		return evidence, evidence.deliveryApproval == (deliveryApproval{})
	case "pending", "paused", "leased":
		if !evidence.valid() {
			return deliveryEvidence{}, false
		}
	default:
		return deliveryEvidence{}, false
	}
	for _, name := range []string{databaseCheckName, databaseInitName} {
		if !slices.ContainsFunc(pod.Status.InitContainerStatuses, func(status corev1.ContainerStatus) bool {
			return status.Name == name && status.ImageID == image && status.State.Terminated != nil && status.State.Terminated.ExitCode == 0
		}) {
			return deliveryEvidence{}, false
		}
	}
	return evidence, slices.ContainsFunc(pod.Status.Conditions, func(condition corev1.PodCondition) bool {
		return condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue
	})
}

// Delivery handoff needs stronger evidence than Deployment availability: its
// replica counters can exclude an earlier Pod that is still terminating.
func deliveryPodsDrained(current, all []corev1.Pod) bool {
	if len(current) != len(all) {
		return false
	}
	for _, pod := range all {
		if !pod.DeletionTimestamp.IsZero() || pod.UID == "" || !slices.ContainsFunc(current, func(expected corev1.Pod) bool {
			return expected.UID == pod.UID && expected.ResourceVersion == pod.ResourceVersion
		}) {
			return false
		}
	}
	return true
}

func pendingDeliveryRefresh(evidence []deliveryEvidence) string {
	bindings := make(map[string]struct{})
	pending := false
	for _, result := range evidence {
		if result.State == "legacy" {
			continue
		}
		pending = pending || result.State == "pending"
		bindings[result.Generation+"/"+result.Database] = struct{}{}
	}
	if !pending || len(bindings) < 2 {
		return ""
	}
	return shortHash(slices.Sorted(maps.Keys(bindings)))
}

func (s *installationRun) observeDelivery(ctx context.Context, deployment *appsv1.Deployment, base string, pods []corev1.Pod, image string) (string, string, error) {
	wait := func(reason, message string) (string, string, error) {
		s.condition("DeliveryReady", false, reason, message)
		return reason, message, nil
	}
	if len(pods) == 0 || len(pods) != int(s.i.replicas()) {
		return wait("DeliveryEvidencePending", "Waiting for all current replicas to report the delivery protocol")
	}
	results := make([]deliveryEvidence, 0, len(pods))
	for index := range pods {
		result, ok := podDeliveryEvidence(&pods[index], image)
		if !ok {
			return wait("DeliveryEvidencePending", "Waiting for valid delivery protocol results from all current replicas")
		}
		results = append(results, result)
	}
	evidence := results[0]
	if slices.ContainsFunc(results[1:], func(result deliveryEvidence) bool {
		return result.State != evidence.State || result.Generation != evidence.Generation ||
			(evidence.State == "pending" && result.Database != evidence.Database)
	}) {
		s.status.DeliveryGeneration, s.status.DeliveryDatabase, s.status.DeliveryReceipt = "", "", ""
		// An init result never changes in a running Pod. Reissue the
		// unapproved template once for this set of database identities.
		if refresh := pendingDeliveryRefresh(results); refresh != "" {
			s.status.DeliveryBaseRevision, s.status.DeliveryRefresh = base, refresh
		}
		if slices.ContainsFunc(results, func(result deliveryEvidence) bool { return result.State == "paused" }) {
			return wait("DeliveryPaused", "A current replica reports that mail and audit delivery are paused in PostgreSQL")
		}
		return wait("DeliveryEvidencePending", "Waiting for consistent delivery protocol results from all current replicas")
	}
	switch evidence.State {
	case "legacy":
		s.status.settleDelivery(deployment, base)
		s.condition("DeliveryReady", true, "LegacyDelivery", "This database uses legacy delivery")
	case "leased":
		s.status.settleDelivery(deployment, base)
		if approval, ok := deliveryTemplateApproval(deployment, base); ok && approval.Generation == evidence.Generation && deployment.UID != "" {
			s.status.DeliveryReceipt = deliveryReceipt(deployment)
		}
		s.condition("DeliveryReady", true, "LeasedDelivery", "Mail and audit use leased delivery")
	case "paused":
		s.status.settleDelivery(deployment, base)
		return wait("DeliveryPaused", "Mail and audit delivery are paused in PostgreSQL")
	case "pending":
		s.status.DeliveryReceipt = ""
		if s.status.DeliveryBaseRevision == base && s.status.DeliveryGeneration == evidence.Generation &&
			s.status.DeliveryDatabase == evidence.Database {
			return wait("DeliveryHandoff", "Waiting for database initialization to activate the approved delivery generation")
		}
		s.status.DeliveryGeneration, s.status.DeliveryDatabase = "", ""
		all, err := s.listWorkloadPods(ctx)
		if err != nil {
			s.condition("DeliveryReady", false, "DeliveryEvidencePending", "Could not verify that the previous delivery processes have exited")
			return "", "", err
		}
		if !deliveryPodsDrained(pods, all) {
			return wait("DeliveryDraining", "Waiting for all previous API Pods to exit before enabling leased delivery")
		}
		// Persist the approval before rendering a Deployment that can act on it.
		s.status.DeliveryBaseRevision = base
		s.status.DeliveryGeneration, s.status.DeliveryDatabase = evidence.Generation, evidence.Database
		return wait("DeliveryHandoff", "All previous API Pods have exited. Initializing the approved delivery generation")
	}
	return "", "", nil
}
