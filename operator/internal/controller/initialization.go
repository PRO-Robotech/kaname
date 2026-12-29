// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

const runtimeCheckRefreshAnnotation = "install.kaname.cloud/runtime-check-refresh"

// initTermination returns the current attempt's result. During CrashLoopBackOff
// kubelet moves the failed attempt to lastState until the next attempt starts.
func initTermination(pod *corev1.Pod, name string) *corev1.ContainerStateTerminated {
	for _, status := range pod.Status.InitContainerStatuses {
		if status.Name != name {
			continue
		}
		result := status.State.Terminated
		if result == nil && status.State.Waiting != nil {
			if last := status.LastTerminationState.Terminated; last != nil && last.ExitCode != 0 {
				result = last
			}
		}
		return result
	}
	return nil
}

func initResult(pod *corev1.Pod, name string) (*corev1.ContainerStateTerminated, string) {
	result := initTermination(pod, name)
	if result != nil && result.ExitCode != 0 {
		return nil, fmt.Sprintf("Pod %s init container %s exited with code %d", pod.Name, name, result.ExitCode)
	}
	return result, ""
}

func podRuntimeCheckRefreshID(pod *corev1.Pod, role string) string {
	if pod.UID == "" || pod.Status.Phase != corev1.PodPending ||
		slices.ContainsFunc(pod.Status.Conditions, func(condition corev1.PodCondition) bool {
			return condition.Status == corev1.ConditionTrue &&
				(condition.Type == corev1.PodInitialized || condition.Type == corev1.PodReady)
		}) {
		return ""
	}
	result := initTermination(pod, databaseInitName)
	if result == nil || result.Signal != 0 || result.ExitCode != initialization.RuntimeCheckStaleExitCode {
		return ""
	}
	id := initialization.RuntimeCheckRefreshID(result.Message)
	if id == "" || databaseChecks([]corev1.Pod{*pod}, 1, role).reason != "RuntimeVerified" {
		return ""
	}
	return id
}

func runtimeCheckRefreshRevision(base, handled string) string {
	if handled == "" {
		return base
	}
	return shortHash(base, "runtime-check-refresh", handled)
}

func (s *installationRun) planRuntimeCheckRefresh(ctx context.Context, desired *appsv1.Deployment, base, role string) error {
	template := desired.Spec.Template.Annotations
	initializerRevision := template[initializerRevisionAnnotation]
	if s.i.Spec.Postgres.Provider != "CloudNativePG" || base == "" || initializerRevision == "" || template[revisionAnnotation] != base {
		// A delivery approval is tied to its exact Deployment generation
		// and Pod cohort. Leave delivery's own revisions to planDelivery.
		return nil
	}
	current := &appsv1.Deployment{}
	if err := s.Reader.Get(ctx, client.ObjectKeyFromObject(desired), current); err != nil {
		return client.IgnoreNotFound(err)
	}
	if current.UID == "" || current.ResourceVersion == "" || !current.DeletionTimestamp.IsZero() ||
		!deliveryControlledBy(current, s.i, groupVersion.String(), "KanameInstallation") {
		return nil
	}
	annotations := current.Spec.Template.Annotations
	if annotations[initializerRevisionAnnotation] != initializerRevision || annotations[deliveryBaseAnnotation] != "" {
		return nil
	}
	recorded := annotations[runtimeCheckRefreshAnnotation]
	revision := annotations[revisionAnnotation]
	if revision != runtimeCheckRefreshRevision(base, recorded) {
		return nil
	}
	handled := make(map[string]struct{})
	if recorded != "" {
		for _, id := range strings.Split(recorded, " ") {
			if !initialization.ValidRuntimeCheckRefreshID(id) {
				return nil
			}
			handled[id] = struct{}{}
		}
	}
	previous := len(handled)
	if !deploymentReady(current, s.i.replicas()) {
		pods, err := s.workloadPods(ctx, current, revision)
		if err != nil {
			return err
		}
		for index := range pods {
			if id := podRuntimeCheckRefreshID(&pods[index], role); id != "" {
				handled[id] = struct{}{}
			}
		}
	}
	if len(handled) > previous {
		// The replacement can encounter another primary change. Retain all
		// handled transitions to suppress replays across rollouts and restarts.
		recorded = strings.Join(slices.Sorted(maps.Keys(handled)), " ")
	}
	if recorded == "" {
		return nil
	}
	template[revisionAnnotation] = runtimeCheckRefreshRevision(base, recorded)
	template[runtimeCheckRefreshAnnotation] = recorded
	desired.UID, desired.ResourceVersion = current.UID, current.ResourceVersion
	return nil
}

type databaseCheckStatus struct {
	confirmed bool
	hasSchema bool
	reason    string
	message   string
}

func databaseChecks(pods []corev1.Pod, replicas int32, expectedRole string) databaseCheckStatus {
	var completed int32
	var hasSchema bool
	var failed string
	role := expectedRole
	for index := range pods {
		pod := &pods[index]
		result, failure := initResult(pod, databaseCheckName)
		if failure != "" {
			// A transport failure on one node must not prevent a healthy
			// replica from bootstrapping a confirmed empty database.
			if failed == "" {
				failed = failure
			}
			continue
		}
		if result == nil {
			continue
		}
		// Missing or malformed schema evidence must never authorize new keys.
		var evidence struct {
			User      string `json:"user"`
			HasSchema *bool  `json:"hasSchema"`
		}
		if err := json.Unmarshal([]byte(result.Message), &evidence); err != nil ||
			evidence.HasSchema == nil || strings.TrimSpace(evidence.User) == "" {
			return databaseCheckStatus{reason: "DatabaseCheckFailed", message: fmt.Sprintf("Pod %s db-check did not report a valid database result", pod.Name)}
		}
		if role != "" && role != evidence.User {
			return databaseCheckStatus{reason: "UnexpectedRuntimeIdentity", message: fmt.Sprintf("Pod %s db-check authenticated as an unexpected role", pod.Name)}
		}
		role = evidence.User
		hasSchema = hasSchema || *evidence.HasSchema
		completed++
	}
	status := databaseCheckStatus{confirmed: completed > 0, hasSchema: hasSchema}
	if failed != "" {
		status.reason = "DatabaseCheckFailed"
		status.message = failed
	} else if completed < replicas {
		status.reason = "DatabaseCheckPending"
		status.message = fmt.Sprintf("db-check completed in %d of %d Pods", completed, replicas)
	} else {
		status.reason = "RuntimeVerified"
		status.message = "Verified the writable database and limited runtime identity over TLS in the current Pods"
	}
	return status
}

func migrationPending(pods []corev1.Pod, replicas int32) (reason, message string) {
	var completed int32
	for index := range pods {
		result, failure := initResult(&pods[index], databaseInitName)
		if failure != "" {
			last := initTermination(&pods[index], databaseInitName)
			if last != nil && last.Signal == 0 && last.ExitCode == initialization.RestoreReviewExitCode &&
				last.Message == initialization.RestoreReviewMessage {
				return "RestoreReviewRequired", initialization.RestoreReviewMessage
			}
			return "InitializationFailed", failure
		}
		if result != nil {
			completed++
		}
	}
	if completed < replicas {
		return "InitializationPending", fmt.Sprintf("Database initialization completed in %d of %d Pods", completed, replicas)
	}
	return "", ""
}

func (s *installationRun) observeInitialization(ctx context.Context, pods []corev1.Pod, expectedRole string, generateKeys bool) (string, string, string, error) {
	checks := databaseChecks(pods, s.i.replicas(), expectedRole)
	s.condition("DatabaseReady", checks.reason == "RuntimeVerified", checks.reason, checks.message)
	// Do not wait for the entire rollout here. With maxSurge=1 the first
	// checked Pod may have to become ready before the next can be scheduled.
	if generateKeys && checks.confirmed {
		if checks.hasSchema {
			const message = "Restore the original authentication key rings for the existing PostgreSQL schema"
			s.condition("MigrationsReady", false, "KeyRecoveryRequired", message)
			return "Authentication", "KeyRecoveryRequired", message, nil
		}
		if err := s.createAuthSecret(ctx); err != nil {
			return phaseFailure("Authentication", err)
		}
	}
	if checks.reason != "RuntimeVerified" {
		s.condition("MigrationsReady", false, "DatabaseCheckRequired", checks.message)
		return "PostgreSQL", checks.reason, checks.message, nil
	}
	if reason, message := migrationPending(pods, s.i.replicas()); reason != "" {
		s.condition("MigrationsReady", false, reason, message)
		return "Migrations", reason, message, nil
	}
	return "", "", "", nil
}
