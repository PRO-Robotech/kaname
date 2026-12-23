// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// initResult returns the current attempt's result. During CrashLoopBackOff
// kubelet moves the failed attempt to lastState until the next attempt starts.
func initResult(pod *corev1.Pod, name string) (*corev1.ContainerStateTerminated, string) {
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
		if result != nil && result.ExitCode != 0 {
			return nil, fmt.Sprintf("Pod %s init container %s exited with code %d", pod.Name, name, result.ExitCode)
		}
		return result, ""
	}
	return nil, ""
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
