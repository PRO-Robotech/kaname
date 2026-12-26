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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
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

func (s *InstallationStatus) clearDeliveryHandoff() {
	s.DeliveryGeneration, s.DeliveryDatabase, s.DeliveryHandoff = "", "", nil
}

func (s *InstallationStatus) clearDeliveryApproval() {
	s.clearDeliveryHandoff()
	s.DeliveryBaseRevision, s.DeliveryRefresh = "", ""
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
		s.clearDeliveryHandoff()
		return
	}
	s.clearDeliveryApproval()
}

func (s *installationRun) planDelivery(ctx context.Context, deployment *appsv1.Deployment, base string) error {
	if s.status.DeliveryBaseRevision != base {
		s.status.clearDeliveryApproval()
	} else {
		approval := deliveryApproval{Generation: s.status.DeliveryGeneration, Database: s.status.DeliveryDatabase}
		if approval.valid() && s.status.DeliveryHandoff != nil {
			applied, err := s.planDeliveryHandoff(ctx, deployment, base, approval, *s.status.DeliveryHandoff)
			if err != nil || applied {
				return err
			}
		}
		s.status.clearDeliveryHandoff()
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
	if err == nil && current.UID != "" && current.ResourceVersion != "" && owns(s.i, current, false) && current.DeletionTimestamp.IsZero() &&
		deliveryReceipt(current) == s.status.DeliveryReceipt {
		if approval, ok := deliveryTemplateApproval(current, base); ok {
			approval.render(deployment, base)
			deployment.UID = current.UID
			deployment.ResourceVersion = current.ResourceVersion
			return nil
		}
	}
	s.status.DeliveryReceipt = ""
	return nil
}

func (s *installationRun) planDeliveryHandoff(ctx context.Context, deployment *appsv1.Deployment, base string, approval deliveryApproval, handoff DeliveryHandoff) (bool, error) {
	if handoff.InstallationGeneration != s.i.Generation || handoff.DeploymentUID == "" || handoff.DeploymentGeneration <= 0 {
		return false, nil
	}
	current := &appsv1.Deployment{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(deployment), current); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if string(current.UID) != handoff.DeploymentUID || current.ResourceVersion == "" ||
		!owns(s.i, current, false) || !current.DeletionTimestamp.IsZero() {
		return false, nil
	}
	if observed, ok := deliveryTemplateApproval(current, base); !ok || observed != approval || current.Generation != handoff.DeploymentGeneration+1 {
		// A restart can preserve the exact rollout that already received the
		// approval. Issuing it for the first time requires fresh drain evidence.
		if current.Generation != handoff.DeploymentGeneration || current.Spec.Template.Annotations[revisionAnnotation] != handoff.SourceRevision ||
			!deploymentReady(current, s.i.replicas()) {
			return false, nil
		}
		ready, err := s.verifyDeliveryHandoff(ctx, current, approval, handoff)
		if err != nil || !ready {
			return false, err
		}
	}
	approval.render(deployment, base)
	deployment.UID = current.UID
	deployment.ResourceVersion = current.ResourceVersion
	return true, nil
}

func (s *installationRun) verifyDeliveryHandoff(ctx context.Context, deployment *appsv1.Deployment, approval deliveryApproval, handoff DeliveryHandoff) (bool, error) {
	pods, err := s.workloadPods(ctx, deployment, handoff.SourceRevision)
	if err != nil || len(pods) != int(s.i.replicas()) || deliveryPodCohort(pods) != handoff.SourcePods {
		return false, err
	}
	image, err := deployedImage(pods, s.i.replicas())
	if err != nil || image == "" {
		return false, err
	}
	for index := range pods {
		result, ok := podDeliveryEvidence(&pods[index], image)
		if !ok || result.State != "pending" || result.deliveryApproval != approval {
			return false, nil
		}
	}
	drained, err := s.deliveryWorkloadsDrained(ctx, pods)
	if err != nil || !drained {
		return false, err
	}
	// Approval is durable, but a decision made before another installation
	// update must not be carried into the new desired configuration.
	latest := &KanameInstallation{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(s.i), latest); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return latest.UID == s.i.UID && latest.DeletionTimestamp.IsZero() && latest.Generation == handoff.InstallationGeneration &&
		latest.Status.DeliveryHandoff != nil && *latest.Status.DeliveryHandoff == handoff &&
		latest.Status.DeliveryBaseRevision == s.status.DeliveryBaseRevision && latest.Status.DeliveryGeneration == approval.Generation &&
		latest.Status.DeliveryDatabase == approval.Database, nil
}

func podDeliveryEvidence(pod *corev1.Pod, image string) (deliveryEvidence, bool) {
	result, _ := initResult(pod, databaseInitName)
	if result == nil {
		return deliveryEvidence{}, false
	}
	var evidence deliveryEvidence
	if json.Unmarshal([]byte(result.Message), &evidence) != nil {
		return deliveryEvidence{}, false
	}
	switch evidence.State {
	case "legacy":
		if evidence.deliveryApproval != (deliveryApproval{}) {
			return deliveryEvidence{}, false
		}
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

func deliveryPodCohort(pods []corev1.Pod) string {
	ids := make([]string, len(pods))
	for index := range pods {
		ids[index] = string(pods[index].UID)
		if owner := metav1.GetControllerOf(&pods[index]); owner != nil {
			ids[index] += "/" + string(owner.UID)
		}
	}
	slices.Sort(ids)
	return shortHash(ids)
}

func (s *installationRun) deliveryWorkloadsDrained(ctx context.Context, pods []corev1.Pod) (bool, error) {
	replicaSets := &appsv1.ReplicaSetList{}
	if err := s.Reader.List(ctx, replicaSets, client.InNamespace(s.i.Namespace), client.MatchingLabels{
		instanceLabel: string(s.i.UID), workloadLabel: "api",
	}); err != nil {
		return false, err
	}
	current := make(map[types.UID]bool, len(pods))
	for index := range pods {
		if owner := metav1.GetControllerOf(&pods[index]); owner != nil {
			current[owner.UID] = true
		}
	}
	for _, rs := range replicaSets.Items {
		if !current[rs.UID] && (ptr.Deref(rs.Spec.Replicas, 1) != 0 || rs.Status.Replicas != 0 || rs.Status.ObservedGeneration != rs.Generation) {
			return false, nil
		}
	}
	all, err := s.listWorkloadPods(ctx)
	return err == nil && deliveryPodsDrained(pods, all), err
}

func deliveryEvidenceRefresh(evidence []deliveryEvidence) string {
	bindings := make(map[string]struct{})
	for _, result := range evidence {
		bindings[result.State+"/"+result.Generation+"/"+result.Database] = struct{}{}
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
		s.status.clearDeliveryHandoff()
		s.status.DeliveryReceipt = ""
		// An init result never changes in a running Pod. Reissue the
		// unapproved template once for this set of database identities.
		s.status.DeliveryBaseRevision, s.status.DeliveryRefresh = base, deliveryEvidenceRefresh(results)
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
		if handoff := s.status.DeliveryHandoff; handoff != nil && handoff.InstallationGeneration == s.i.Generation &&
			handoff.DeploymentUID == string(deployment.UID) && deployment.Generation == handoff.DeploymentGeneration+1 &&
			s.status.DeliveryBaseRevision == base && s.status.DeliveryGeneration == evidence.Generation && s.status.DeliveryDatabase == evidence.Database {
			return wait("DeliveryHandoff", "Waiting for database initialization to activate the approved delivery generation")
		}
		s.status.clearDeliveryHandoff()
		if s.i.Generation <= 0 || deployment.UID == "" || deployment.Generation <= 0 || deployment.Spec.Template.Annotations[revisionAnnotation] == "" {
			return wait("DeliveryEvidencePending", "Waiting for a current Deployment revision")
		}
		drained, err := s.deliveryWorkloadsDrained(ctx, pods)
		if err != nil {
			s.condition("DeliveryReady", false, "DeliveryEvidencePending", "Could not verify that the previous delivery processes have exited")
			return "", "", err
		}
		if !drained {
			return wait("DeliveryDraining", "Waiting for all previous API Pods to exit before enabling leased delivery")
		}
		// Persist the approval before rendering a Deployment that can act on it.
		s.status.DeliveryBaseRevision = base
		s.status.DeliveryGeneration, s.status.DeliveryDatabase = evidence.Generation, evidence.Database
		s.status.DeliveryHandoff = &DeliveryHandoff{
			InstallationGeneration: s.i.Generation,
			DeploymentUID:          string(deployment.UID),
			DeploymentGeneration:   deployment.Generation,
			SourceRevision:         deployment.Spec.Template.Annotations[revisionAnnotation],
			SourcePods:             deliveryPodCohort(pods),
		}
		return wait("DeliveryHandoff", "All previous API Pods have exited. Initializing the approved delivery generation")
	}
	return "", "", nil
}
