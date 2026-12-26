// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

const (
	deliveryGenerationEnv  = "KANAME_DELIVERY_GENERATION"
	deliveryDatabaseEnv    = "KANAME_DELIVERY_DATABASE"
	deliveryBaseAnnotation = "install.kaname.cloud/delivery-base-revision"
)

var deliveryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var deliveryDatabaseHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

type deliveryEvidence struct {
	State                 string `json:"deliveryState"`
	ResponseReviewPending *bool  `json:"responseReviewPending,omitempty"`
	deliveryApproval
}

func (e deliveryEvidence) needsReview() bool {
	return ptr.Deref(e.ResponseReviewPending, false)
}

func (e deliveryEvidence) needsHandoff() bool {
	return e.State == "pending" || (e.State == "leased" && e.needsReview())
}

func (e deliveryEvidence) matchesHandoff(approval deliveryApproval, handoff DeliveryHandoff) bool {
	return e.needsHandoff() && e.deliveryApproval == approval &&
		e.needsReview() == (handoff.PreviousProcessesChallenge != "")
}

type deliveryApproval struct {
	Generation string `json:"deliveryGeneration"`
	Database   string `json:"deliveryDatabase"`
}

func (a deliveryApproval) valid() bool {
	return deliveryUUID.MatchString(a.Generation) && a.Generation != "00000000-0000-0000-0000-000000000000" &&
		deliveryDatabaseHash.MatchString(a.Database)
}

func (a deliveryApproval) revision(b deliveryhandoff.Binding) string {
	b.Revision = ""
	return shortHash("delivery-approval", a, b)
}

func (a deliveryApproval) render(deployment *appsv1.Deployment, b deliveryhandoff.Binding) {
	template := &deployment.Spec.Template
	template.Annotations[deliveryBaseAnnotation] = b.BaseRevision
	template.Annotations[revisionAnnotation] = a.revision(b)
	b.Revision = template.Annotations[revisionAnnotation]
	binding, err := json.Marshal(b)
	if err != nil {
		panic(err) // A binding contains only primitive fields.
	}
	const volumeName = "delivery-api"
	template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{
		Name: volumeName, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			DefaultMode: ptr.To(int32(0440)),
			Sources: []corev1.VolumeProjection{
				{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: deliveryhandoff.TokenFile, ExpirationSeconds: ptr.To(int64(600))}},
				{ConfigMap: &corev1.ConfigMapProjection{
					LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"},
					Items:                []corev1.KeyToPath{{Key: "ca.crt", Path: deliveryhandoff.CAFile}},
				}},
			},
		}},
	})
	for index := range template.Spec.InitContainers {
		init := &template.Spec.InitContainers[index]
		if init.Name == databaseInitName {
			init.Env = append(init.Env,
				corev1.EnvVar{Name: deliveryGenerationEnv, Value: a.Generation},
				corev1.EnvVar{Name: deliveryDatabaseEnv, Value: a.Database},
				corev1.EnvVar{Name: deliveryhandoff.BindingEnv, Value: string(binding)},
				corev1.EnvVar{Name: deliveryhandoff.PodNameEnv, ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"},
				}},
				corev1.EnvVar{Name: deliveryhandoff.PodUIDEnv, ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.uid"},
				}},
			)
			init.VolumeMounts = append(init.VolumeMounts, readOnlyMount(volumeName, deliveryhandoff.APIMount))
		}
	}
}

func deliveryTemplateApproval(deployment *appsv1.Deployment, base string) (deliveryApproval, bool) {
	approval, _, ok := deliveryTemplateBinding(deployment, base)
	return approval, ok
}

func deliveryTemplateBinding(deployment *appsv1.Deployment, base string) (deliveryApproval, deliveryhandoff.Binding, bool) {
	template := &deployment.Spec.Template
	approval := deliveryApproval{}
	var binding deliveryhandoff.Binding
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
			case deliveryhandoff.BindingEnv:
				if json.Unmarshal([]byte(env.Value), &binding) != nil {
					return deliveryApproval{}, deliveryhandoff.Binding{}, false
				}
			}
		}
	}
	return approval, binding, binding.BaseRevision == base && template.Annotations[deliveryBaseAnnotation] == base &&
		approval.valid() && binding.InstallationUID != "" && binding.DeploymentUID != "" &&
		binding.Revision == template.Annotations[revisionAnnotation] && binding.Revision == approval.revision(binding)
}

func (s *installationRun) deliveryBinding(base string, handoff DeliveryHandoff) deliveryhandoff.Binding {
	return deliveryhandoff.Binding{
		Handoff: handoff, Namespace: s.i.Namespace, Installation: s.i.Name, InstallationUID: string(s.i.UID),
		RestartHash: deliveryhandoff.RestartHash(s.i.Spec.RestartToken), BaseRevision: base,
	}
}

func (s *InstallationStatus) clearDeliveryHandoff() {
	s.DeliveryGeneration, s.DeliveryDatabase, s.DeliveryHandoff = "", "", nil
	s.DeliveryActivation = nil
}

func (s *InstallationStatus) clearDeliveryApproval() {
	s.clearDeliveryHandoff()
	s.PreviousProcessesChallenge = ""
	s.DeliveryBaseRevision, s.DeliveryRefresh = "", ""
}

func deliveryReceipt(deployment *appsv1.Deployment) string {
	return shortHash(deployment.UID, deployment.Spec.Template.Annotations[revisionAnnotation])
}

func deliveryRefreshRevision(base, refresh string) string {
	return shortHash(base, "delivery-refresh", refresh)
}

func (s *InstallationStatus) settleDelivery(deployment *appsv1.Deployment, base string) {
	s.DeliveryReceipt, s.PreviousProcessesChallenge = "", ""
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
		if s.status.DeliveryHandoff != nil {
			s.status.PreviousProcessesChallenge = ""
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
		if approval, binding, ok := deliveryTemplateBinding(current, base); ok {
			approval.render(deployment, binding)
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
	binding := s.deliveryBinding(base, handoff)
	binding.Revision = approval.revision(binding)
	if observed, currentBinding, ok := deliveryTemplateBinding(current, base); !ok || observed != approval ||
		currentBinding != binding || current.Generation != handoff.DeploymentGeneration+1 {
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
	} else if handoff.PreviousProcessesChallenge != "" {
		current, err := s.currentDeliveryHandoff(ctx, binding, approval)
		if err != nil || !current {
			return false, err
		}
	}
	approval.render(deployment, binding)
	deployment.UID = current.UID
	deployment.ResourceVersion = current.ResourceVersion
	return true, nil
}

func (s *installationRun) verifyDeliveryHandoff(ctx context.Context, deployment *appsv1.Deployment, approval deliveryApproval, handoff DeliveryHandoff) (bool, error) {
	pods, err := s.workloadPods(ctx, deployment, handoff.SourceRevision)
	if err != nil || len(pods) != int(s.i.replicas()) ||
		deliveryPodCohort(pods, handoff.PreviousProcessesChallenge != "") != handoff.SourcePods {
		return false, err
	}
	image, err := deployedImage(pods, s.i.replicas())
	if err != nil || image == "" {
		return false, err
	}
	for index := range pods {
		result, ok := podDeliveryEvidence(&pods[index], image)
		if !ok || !result.matchesHandoff(approval, handoff) {
			return false, nil
		}
	}
	drained, err := s.deliveryWorkloadsDrained(ctx, pods)
	if err != nil || !drained {
		return false, err
	}
	return s.currentDeliveryHandoff(ctx, s.deliveryBinding(s.status.DeliveryBaseRevision, handoff), approval)
}

func (s *installationRun) currentDeliveryHandoff(ctx context.Context, binding deliveryhandoff.Binding, approval deliveryApproval) (bool, error) {
	// Read past the reconcile snapshot: changing the owner confirmation has
	// no effect on the Installation generation.
	latest := &KanameInstallation{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(s.i), latest); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	status := latest.Status
	return matchesDeliveryInstallation(latest, binding) &&
		status.DeliveryHandoff != nil && *status.DeliveryHandoff == binding.Handoff &&
		status.DeliveryBaseRevision == binding.BaseRevision && status.DeliveryGeneration == approval.Generation &&
		status.DeliveryDatabase == approval.Database &&
		binding.PreviousProcessesConfirmed(status.PreviousProcessesChallenge,
			latest.Annotations[deliveryhandoff.PreviousProcessesAnnotation], approval.Generation, approval.Database), nil
}

func matchesDeliveryInstallation(i *KanameInstallation, b deliveryhandoff.Binding) bool {
	return string(i.UID) == b.InstallationUID && i.DeletionTimestamp.IsZero() && i.Generation == b.InstallationGeneration &&
		deliveryhandoff.RestartHash(i.Spec.RestartToken) == b.RestartHash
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
		if evidence.deliveryApproval != (deliveryApproval{}) || evidence.ResponseReviewPending != nil {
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

func deliveryPodCohort(pods []corev1.Pod, review bool) string {
	ids := make([]string, len(pods))
	for index := range pods {
		ids[index] = string(pods[index].UID)
		if owner := metav1.GetControllerOf(&pods[index]); owner != nil {
			ids[index] += "/" + string(owner.UID)
		}
	}
	slices.Sort(ids)
	if review {
		return fullHash(ids)
	}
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
		binding := result.State + "/" + result.Generation + "/" + result.Database
		if result.ResponseReviewPending != nil {
			binding += "/" + strconv.FormatBool(*result.ResponseReviewPending)
		}
		bindings[binding] = struct{}{}
	}
	return shortHash(slices.Sorted(maps.Keys(bindings)))
}

func (s *installationRun) observeDelivery(ctx context.Context, deployment *appsv1.Deployment, base string, pods []corev1.Pod, image string) (string, string, error) {
	wait := func(reason, message string) (string, string, error) {
		s.condition("DeliveryReady", false, reason, message)
		return reason, message, nil
	}
	if len(pods) == 0 || len(pods) != int(s.i.replicas()) {
		s.status.PreviousProcessesChallenge = ""
		return wait("DeliveryEvidencePending", "Waiting for all current replicas to report the delivery protocol")
	}
	results := make([]deliveryEvidence, 0, len(pods))
	for index := range pods {
		result, ok := podDeliveryEvidence(&pods[index], image)
		if !ok {
			s.status.PreviousProcessesChallenge = ""
			return wait("DeliveryEvidencePending", "Waiting for valid delivery protocol results from all current replicas")
		}
		results = append(results, result)
	}
	evidence := results[0]
	if slices.ContainsFunc(results[1:], func(result deliveryEvidence) bool {
		return result.State != evidence.State || result.Generation != evidence.Generation ||
			!ptr.Equal(result.ResponseReviewPending, evidence.ResponseReviewPending) ||
			(evidence.needsHandoff() && result.Database != evidence.Database)
	}) {
		s.status.clearDeliveryHandoff()
		s.status.DeliveryReceipt, s.status.PreviousProcessesChallenge = "", ""
		// An init result never changes in a running Pod. Reissue the
		// unapproved template once for this set of database identities.
		s.status.DeliveryBaseRevision, s.status.DeliveryRefresh = base, deliveryEvidenceRefresh(results)
		if slices.ContainsFunc(results, func(result deliveryEvidence) bool { return result.State == "paused" }) {
			return wait("DeliveryPaused", "A current replica reports that mail and audit delivery are paused in PostgreSQL")
		}
		return wait("DeliveryEvidencePending", "Waiting for consistent delivery protocol results from all current replicas")
	}
	if evidence.needsHandoff() {
		s.status.DeliveryReceipt = ""
		// All current pods have initialized and still need a handoff. A decision
		// that was not consumed cannot keep this rollout waiting indefinitely.
		s.status.clearDeliveryHandoff()
		if evidence.State == "leased" {
			s.condition("DeliveryReady", true, "LeasedDelivery", "Mail and audit continue using leased delivery")
			wait = func(reason, message string) (string, string, error) { return reason, message, nil }
		}
		if s.i.UID == "" || s.i.Generation <= 0 || deployment.UID == "" || deployment.Generation <= 0 ||
			deployment.Spec.Template.Annotations[revisionAnnotation] == "" {
			s.status.PreviousProcessesChallenge = ""
			return wait("DeliveryEvidencePending", "Waiting for a current Deployment revision")
		}
		drained, err := s.deliveryWorkloadsDrained(ctx, pods)
		if err != nil {
			s.status.PreviousProcessesChallenge = ""
			wait("DeliveryEvidencePending", "Could not verify that the previous API processes have exited")
			return "", "", err
		}
		if !drained {
			s.status.PreviousProcessesChallenge = ""
			if evidence.needsReview() {
				return wait("DeliveryDraining", "Waiting for all previous API Pods to exit before enabling response cleanup")
			}
			return wait("DeliveryDraining", "Waiting for all previous API Pods to exit before enabling leased delivery")
		}
		handoff := DeliveryHandoff{
			InstallationGeneration: s.i.Generation,
			DeploymentUID:          string(deployment.UID),
			DeploymentGeneration:   deployment.Generation,
			SourceRevision:         deployment.Spec.Template.Annotations[revisionAnnotation],
			SourcePods:             deliveryPodCohort(pods, evidence.needsReview()),
		}
		s.status.DeliveryBaseRevision = base
		if evidence.needsReview() {
			challenge, err := s.confirmPreviousProcesses(ctx, s.deliveryBinding(base, handoff), evidence.deliveryApproval)
			if err != nil {
				return "", "", err
			}
			if challenge == "" {
				return wait("PreviousProcessesUnconfirmed", "Waiting for the owner to confirm that previous API processes and external executors have stopped or been isolated")
			}
			handoff.PreviousProcessesChallenge = challenge
		} else {
			s.status.PreviousProcessesChallenge = ""
		}
		// Persist the approval before rendering a Deployment that can act on it.
		s.status.DeliveryGeneration, s.status.DeliveryDatabase = evidence.Generation, evidence.Database
		s.status.DeliveryHandoff = &handoff
		if evidence.needsReview() {
			return wait("DeliveryHandoff", "All previous API Pods have exited. Checking the approval for response cleanup")
		}
		return wait("DeliveryHandoff", "All previous API Pods have exited. Initializing the approved delivery generation")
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
	}
	return "", "", nil
}

func (s *installationRun) confirmPreviousProcesses(ctx context.Context, binding deliveryhandoff.Binding, approval deliveryApproval) (string, error) {
	challenge := s.status.PreviousProcessesChallenge
	if !binding.MatchesPreviousProcessesChallenge(challenge, approval.Generation, approval.Database) {
		s.status.PreviousProcessesChallenge = binding.NewPreviousProcessesChallenge(approval.Generation, approval.Database)
		return "", nil
	}

	latest := &KanameInstallation{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(s.i), latest); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	if !matchesDeliveryInstallation(latest, binding) || latest.Status.DeliveryBaseRevision != binding.BaseRevision ||
		latest.Status.PreviousProcessesChallenge != challenge ||
		latest.Annotations[deliveryhandoff.PreviousProcessesAnnotation] != challenge {
		return "", nil
	}
	return challenge, nil
}
