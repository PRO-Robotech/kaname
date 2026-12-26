// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

var activationNonce = regexp.MustCompile(`^[0-9a-f]{32}$`)

func deliveryActivationRole(b deliveryhandoff.Binding, decision *deliveryhandoff.Decision) *rbacv1.Role {
	rules := []rbacv1.PolicyRule{
		{APIGroups: []string{groupVersion.Group}, Resources: []string{"kanameinstallations"}, ResourceNames: []string{b.Installation}, Verbs: []string{"get"}},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, ResourceNames: []string{b.DeploymentName()}, Verbs: []string{"get"}},
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{b.RequestName()}, Verbs: []string{"patch"}},
	}
	if decision != nil && decision.Revision == b.Revision && decision.Approved() {
		rules = append(rules,
			rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, ResourceNames: activationObjectNames(decision.Pods), Verbs: []string{"get"}},
			rbacv1.PolicyRule{APIGroups: []string{"apps"}, Resources: []string{"replicasets"}, ResourceNames: activationObjectNames(decision.ReplicaSets), Verbs: []string{"get"}},
		)
	}
	return &rbacv1.Role{
		TypeMeta:   metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "Role"},
		ObjectMeta: metav1.ObjectMeta{Name: b.RequestName(), Namespace: b.Namespace},
		Rules:      rules,
	}
}

func activationObjectNames(objects []deliveryhandoff.ObjectVersion) []string {
	names := make([]string, 0, len(objects))
	for _, object := range objects {
		names = append(names, object.Name)
	}
	slices.Sort(names)
	return names
}

func deliveryActivationResources(b deliveryhandoff.Binding, decision *deliveryhandoff.Decision) []client.Object {
	return []client.Object{
		&corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
			ObjectMeta: metav1.ObjectMeta{Name: b.RequestName(), Namespace: b.Namespace},
		},
		deliveryActivationRole(b, decision),
		&rbacv1.RoleBinding{
			TypeMeta:   metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "RoleBinding"},
			ObjectMeta: metav1.ObjectMeta{Name: b.RequestName(), Namespace: b.Namespace},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: b.RequestName()},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: b.DeploymentName(), Namespace: b.Namespace}},
		},
	}
}

func deliveryControlledBy(object client.Object, owner client.Object, apiVersion, kind string) bool {
	ref := metav1.GetControllerOf(object)
	return ref != nil && ref.UID == owner.GetUID() && ref.Name == owner.GetName() && ref.APIVersion == apiVersion && ref.Kind == kind
}

func activationVersion(object client.Object) deliveryhandoff.ObjectVersion {
	return deliveryhandoff.ObjectVersion{Name: object.GetName(), UID: string(object.GetUID()), ResourceVersion: object.GetResourceVersion()}
}

func (s *installationRun) observeDeliveryActivation(ctx context.Context, b deliveryhandoff.Binding, approval deliveryApproval) error {
	intent := &corev1.ConfigMap{}
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: b.Namespace, Name: b.RequestName()}, intent); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !owns(s.i, intent, false) || !intent.DeletionTimestamp.IsZero() {
		return nil
	}
	var request deliveryhandoff.Request
	if json.Unmarshal([]byte(intent.Data[deliveryhandoff.RequestKey]), &request) != nil ||
		!activationNonce.MatchString(request.Nonce) || request.Revision != b.Revision || request.PodName == "" || request.PodUID == "" {
		return nil
	}
	if current := s.status.DeliveryActivation; current != nil && current.Request == request {
		return nil
	}
	decision, err := s.deliveryActivationSnapshot(ctx, b, approval, request)
	if err != nil {
		return err
	}
	// Publish the result only after granting reads of exactly the objects in the census.
	if err := s.apply(ctx, deliveryActivationRole(b, &decision)); err != nil {
		return err
	}
	s.status.DeliveryActivation = &decision
	return nil
}

func (s *installationRun) deliveryActivationSnapshot(ctx context.Context, b deliveryhandoff.Binding, approval deliveryApproval, request deliveryhandoff.Request) (deliveryhandoff.Decision, error) {
	denied := deliveryhandoff.Decision{Request: request}
	deployment := &appsv1.Deployment{}
	key := client.ObjectKey{Namespace: b.Namespace, Name: b.DeploymentName()}
	if err := s.Reader.Get(ctx, key, deployment); err != nil {
		return denied, client.IgnoreNotFound(err)
	}
	actual, binding, ok := deliveryTemplateBinding(deployment, b.BaseRevision)
	if !ok || binding != b || actual != approval || !deliveryControlledBy(deployment, s.i, groupVersion.String(), "KanameInstallation") || !deployment.DeletionTimestamp.IsZero() ||
		string(deployment.UID) != b.DeploymentUID || deployment.Generation != b.DeploymentGeneration+1 {
		return denied, nil
	}
	sets := &appsv1.ReplicaSetList{}
	if err := s.Reader.List(ctx, sets, client.InNamespace(b.Namespace), client.MatchingLabels{
		instanceLabel: b.InstallationUID, workloadLabel: "api",
	}); err != nil {
		return denied, err
	}
	pods, err := s.listWorkloadPods(ctx)
	if err != nil {
		return denied, err
	}
	decision := s.matchDeliveryActivation(deployment, b, approval, request, pods, sets.Items)
	latest := &KanameInstallation{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(s.i), latest); err != nil {
		return denied, client.IgnoreNotFound(err)
	}
	if string(latest.UID) != b.InstallationUID || latest.Generation != b.InstallationGeneration || !latest.DeletionTimestamp.IsZero() ||
		deliveryhandoff.RestartHash(latest.Spec.RestartToken) != b.RestartHash || latest.Status.DeliveryHandoff == nil ||
		*latest.Status.DeliveryHandoff != b.Handoff || latest.Status.DeliveryBaseRevision != b.BaseRevision ||
		latest.Status.DeliveryGeneration != approval.Generation || latest.Status.DeliveryDatabase != approval.Database {
		return denied, nil
	}
	return decision, nil
}

func (s *installationRun) matchDeliveryActivation(deployment *appsv1.Deployment, b deliveryhandoff.Binding, approval deliveryApproval, request deliveryhandoff.Request, pods []corev1.Pod, sets []appsv1.ReplicaSet) deliveryhandoff.Decision {
	denied := deliveryhandoff.Decision{Request: request}
	// With maxSurge=1 and maxUnavailable=0, the first initializing Pod
	// must coexist with the entire examined source cohort.
	if len(pods) != int(s.i.replicas())+1 {
		return denied
	}
	byName := make(map[string]*appsv1.ReplicaSet, len(sets))
	for index := range sets {
		byName[sets[index].Name] = &sets[index]
	}
	active := make(map[string]int32)
	sources := make([]corev1.Pod, 0, len(pods)-1)
	found := false
	decision := denied
	for index := range pods {
		pod := &pods[index]
		owner := metav1.GetControllerOf(pod)
		if pod.UID == "" || pod.ResourceVersion == "" || !pod.DeletionTimestamp.IsZero() || owner == nil ||
			owner.Kind != "ReplicaSet" || owner.APIVersion != appsv1.SchemeGroupVersion.String() ||
			pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
			return denied
		}
		rs := byName[owner.Name]
		revision := pod.Annotations[revisionAnnotation]
		if rs == nil || rs.UID != owner.UID || !rs.DeletionTimestamp.IsZero() ||
			!deliveryControlledBy(rs, deployment, appsv1.SchemeGroupVersion.String(), "Deployment") || rs.Spec.Template.Annotations[revisionAnnotation] != revision {
			return denied
		}
		switch {
		case revision == b.SourceRevision:
			sources = append(sources, *pod)
		case revision == b.Revision && pod.Name == request.PodName && string(pod.UID) == request.PodUID && !found:
			found = true
		default:
			return denied
		}
		active[rs.Name]++
		decision.Pods = append(decision.Pods, activationVersion(pod))
	}
	if !found || len(sources) != int(s.i.replicas()) || deliveryPodCohort(sources) != b.SourcePods {
		return denied
	}
	image, err := deployedImage(sources, s.i.replicas())
	if err != nil || image == "" {
		return denied
	}
	for index := range sources {
		evidence, ok := podDeliveryEvidence(&sources[index], image)
		if !ok || evidence.State != "pending" || evidence.deliveryApproval != approval {
			return denied
		}
	}
	for index := range sets {
		rs := &sets[index]
		count := active[rs.Name]
		if ptr.Deref(rs.Spec.Replicas, 1) != count || (count == 0 && (rs.Status.Replicas != 0 || rs.Status.ObservedGeneration != rs.Generation)) {
			return denied
		}
		if deliveryControlledBy(rs, deployment, appsv1.SchemeGroupVersion.String(), "Deployment") {
			if rs.UID == "" || rs.ResourceVersion == "" {
				return denied
			}
			decision.ReplicaSets = append(decision.ReplicaSets, activationVersion(rs))
		}
	}
	return decision
}
