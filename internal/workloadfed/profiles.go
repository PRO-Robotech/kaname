// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"fmt"
	"slices"
	"strings"
)

// ProfileConstraints holds typed binding-level claim requirements per workload profile.
type ProfileConstraints struct {
	Kubernetes    *KubernetesConstraints    `json:"kubernetes,omitempty"`
	Iori          *IoriConstraints          `json:"iori,omitempty"`
	GitHubActions *GitHubActionsConstraints `json:"github_actions,omitempty"`
	GitLabCI      *GitLabCIConstraints      `json:"gitlab_ci,omitempty"`
}

// KubernetesConstraints optionally narrows nested kubernetes.io projected token claims.
type KubernetesConstraints struct {
	Namespace          string `json:"namespace,omitempty"`
	ServiceAccountName string `json:"service_account_name,omitempty"`
	ServiceAccountUID  string `json:"service_account_uid,omitempty"`
}

// IoriConstraints pins the canonical Iori enrollment triple and Kubernetes UIDs.
type IoriConstraints struct {
	ClusterID         string `json:"cluster_id"`
	AccountID         string `json:"account_id"`
	ApplicationID     string `json:"application_id"`
	NamespaceUID      string `json:"namespace_uid"`
	ServiceAccountUID string `json:"service_account_uid"`
}

// GitHubActionsConstraints enforces durable GitHub repository & workflow claims.
type GitHubActionsConstraints struct {
	RepositoryOwnerID       string   `json:"repository_owner_id"`
	RepositoryID            string   `json:"repository_id"`
	AllowedRefs             []string `json:"allowed_refs,omitempty"`
	AllowedEnvironments     []string `json:"allowed_environments,omitempty"`
	RequireReusableWorkflow bool     `json:"require_reusable_workflow,omitempty"`
	AllowedJobWorkflowRefs  []string `json:"allowed_job_workflow_refs,omitempty"`
}

// GitLabCIConstraints enforces durable GitLab project, ref, and pipeline rules.
type GitLabCIConstraints struct {
	JobProjectID           string   `json:"job_project_id"`
	AllowedRefs            []string `json:"allowed_refs"`
	AllowedRefTypes        []string `json:"allowed_ref_types"`
	AllowedPipelineSources []string `json:"allowed_pipeline_sources"`
	RequireRefProtected    bool     `json:"require_ref_protected"`
}

// ValidateForProfile checks that the configured constraints are complete and valid for profile.
func (c ProfileConstraints) ValidateForProfile(profile Profile) error {
	switch profile {
	case ProfileKubernetes:
		return nil
	case ProfileIori:
		if c.Iori == nil ||
			c.Iori.ClusterID == "" ||
			c.Iori.AccountID == "" ||
			c.Iori.ApplicationID == "" ||
			c.Iori.NamespaceUID == "" ||
			c.Iori.ServiceAccountUID == "" {
			return fmt.Errorf("%w: IORI profile requires cluster_id, account_id, application_id, namespace_uid, and service_account_uid", ErrInvalidArgument)
		}
		return nil
	case ProfileGitHubActions:
		if c.GitHubActions == nil ||
			c.GitHubActions.RepositoryOwnerID == "" ||
			c.GitHubActions.RepositoryID == "" ||
			(len(c.GitHubActions.AllowedRefs) == 0 && len(c.GitHubActions.AllowedEnvironments) == 0) {
			return fmt.Errorf("%w: GITHUB_ACTIONS profile requires repository_owner_id, repository_id, and allowed_refs or allowed_environments", ErrInvalidArgument)
		}
		if c.GitHubActions.RequireReusableWorkflow && len(c.GitHubActions.AllowedJobWorkflowRefs) == 0 {
			return fmt.Errorf("%w: GITHUB_ACTIONS reusable workflow requires allowed_job_workflow_refs", ErrInvalidArgument)
		}
		return nil
	case ProfileGitLabCI:
		if c.GitLabCI == nil ||
			c.GitLabCI.JobProjectID == "" ||
			len(c.GitLabCI.AllowedRefs) == 0 ||
			len(c.GitLabCI.AllowedRefTypes) == 0 ||
			len(c.GitLabCI.AllowedPipelineSources) == 0 {
			return fmt.Errorf("%w: GITLAB_CI profile requires job_project_id, allowed_refs, allowed_ref_types, and allowed_pipeline_sources", ErrInvalidArgument)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown profile %q", ErrInvalidArgument, profile)
	}
}

// ValidateProfileClaims checks signed JWT payload claims against the binding's profile rules.
func ValidateProfileClaims(profile Profile, constraints ProfileConstraints, subject string, claims map[string]any) error {
	switch profile {
	case ProfileKubernetes:
		return validateKubernetesClaims(constraints.Kubernetes, subject, claims)
	case ProfileIori:
		return validateIoriClaims(constraints.Iori, subject, claims)
	case ProfileGitHubActions:
		return validateGitHubActionsClaims(constraints.GitHubActions, claims)
	case ProfileGitLabCI:
		return validateGitLabCIClaims(constraints.GitLabCI, claims)
	default:
		return fmt.Errorf("%w: unknown profile %q", ErrInvalidProfileClaims, profile)
	}
}

func validateKubernetesClaims(c *KubernetesConstraints, subject string, claims map[string]any) error {
	if !strings.HasPrefix(subject, "system:serviceaccount:") {
		return fmt.Errorf("%w: kubernetes subject must have system:serviceaccount prefix", ErrInvalidProfileClaims)
	}
	parts := strings.Split(strings.TrimPrefix(subject, "system:serviceaccount:"), ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("%w: malformed kubernetes serviceaccount subject", ErrInvalidProfileClaims)
	}
	if c == nil {
		return nil
	}
	if c.Namespace != "" && parts[0] != c.Namespace {
		return fmt.Errorf("%w: kubernetes namespace mismatch", ErrInvalidProfileClaims)
	}
	if c.ServiceAccountName != "" && parts[1] != c.ServiceAccountName {
		return fmt.Errorf("%w: kubernetes serviceaccount name mismatch", ErrInvalidProfileClaims)
	}
	if c.ServiceAccountUID != "" {
		k8s, _ := claims["kubernetes.io"].(map[string]any)
		sa, _ := k8s["serviceaccount"].(map[string]any)
		uid, _ := sa["uid"].(string)
		if uid != c.ServiceAccountUID {
			return fmt.Errorf("%w: kubernetes serviceaccount uid mismatch", ErrInvalidProfileClaims)
		}
	}
	return nil
}

func validateIoriClaims(c *IoriConstraints, subject string, claims map[string]any) error {
	if c == nil {
		return fmt.Errorf("%w: missing IORI enrollment constraints", ErrInvalidProfileClaims)
	}
	wantSub := "system:serviceaccount:" + c.AccountID + ":" + c.ApplicationID
	if subject != wantSub {
		return fmt.Errorf("%w: IORI subject does not match canonical accountId/applicationId", ErrInvalidProfileClaims)
	}
	k8s, ok := claims["kubernetes.io"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: IORI requires kubernetes.io claim object", ErrInvalidProfileClaims)
	}
	ns, _ := k8s["namespace"].(string)
	if ns != c.AccountID {
		return fmt.Errorf("%w: IORI kubernetes.io.namespace mismatch", ErrInvalidProfileClaims)
	}
	sa, ok := k8s["serviceaccount"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: IORI requires kubernetes.io.serviceaccount object", ErrInvalidProfileClaims)
	}
	saName, _ := sa["name"].(string)
	saUID, _ := sa["uid"].(string)
	if saName != c.ApplicationID || saUID != c.ServiceAccountUID {
		return fmt.Errorf("%w: IORI serviceaccount name or uid mismatch", ErrInvalidProfileClaims)
	}
	// Standard Kubernetes projected JWTs carry namespace by name and
	// serviceaccount.{name,uid}, while clusterId and namespaceUID are
	// verified against the platform-confirmed iori_workload_enrollments row
	// (06-kubernetes-iori.md). When optional cluster_id/namespace_uid claims
	// are also present in the JWT, they MUST match the pinned constraints.
	if clusterID, ok := stringClaimFromMaps(claims, "iori_cluster_id", "iori", "cluster_id"); ok && clusterID != c.ClusterID {
		return fmt.Errorf("%w: IORI cluster_id mismatch", ErrInvalidProfileClaims)
	}
	nsUID, hasNsUID := stringClaimFromMaps(claims, "iori_namespace_uid", "iori", "namespace_uid")
	if !hasNsUID {
		nsUID, hasNsUID = k8s["namespace_uid"].(string)
	}
	if hasNsUID && nsUID != c.NamespaceUID {
		return fmt.Errorf("%w: IORI namespace_uid mismatch", ErrInvalidProfileClaims)
	}
	return nil
}

func validateGitHubActionsClaims(c *GitHubActionsConstraints, claims map[string]any) error {
	if c == nil {
		return fmt.Errorf("%w: missing GITHUB_ACTIONS constraints", ErrInvalidProfileClaims)
	}
	ownerID, _ := claims["repository_owner_id"].(string)
	repoID, _ := claims["repository_id"].(string)
	if ownerID == "" || ownerID != c.RepositoryOwnerID {
		return fmt.Errorf("%w: repository_owner_id mismatch", ErrInvalidProfileClaims)
	}
	if repoID == "" || repoID != c.RepositoryID {
		return fmt.Errorf("%w: repository_id mismatch", ErrInvalidProfileClaims)
	}

	ref, _ := claims["ref"].(string)
	env, _ := claims["environment"].(string)
	refMatched := len(c.AllowedRefs) > 0 && ref != "" && slices.Contains(c.AllowedRefs, ref)
	envMatched := len(c.AllowedEnvironments) > 0 && env != "" && slices.Contains(c.AllowedEnvironments, env)
	if !refMatched && !envMatched {
		return fmt.Errorf("%w: neither ref nor environment matches allowed GitHub Actions policy", ErrInvalidProfileClaims)
	}
	if c.RequireReusableWorkflow || len(c.AllowedJobWorkflowRefs) > 0 {
		jwr, _ := claims["job_workflow_ref"].(string)
		if jwr == "" || !slices.Contains(c.AllowedJobWorkflowRefs, jwr) {
			return fmt.Errorf("%w: job_workflow_ref mismatch", ErrInvalidProfileClaims)
		}
	}
	return nil
}

func validateGitLabCIClaims(c *GitLabCIConstraints, claims map[string]any) error {
	if c == nil {
		return fmt.Errorf("%w: missing GITLAB_CI constraints", ErrInvalidProfileClaims)
	}
	projID, _ := claims["job_project_id"].(string)
	if projID == "" || projID != c.JobProjectID {
		return fmt.Errorf("%w: job_project_id mismatch", ErrInvalidProfileClaims)
	}
	ref, _ := claims["ref"].(string)
	if ref == "" || !slices.Contains(c.AllowedRefs, ref) {
		return fmt.Errorf("%w: GitLab ref mismatch", ErrInvalidProfileClaims)
	}
	refType, _ := claims["ref_type"].(string)
	if refType == "" || !slices.Contains(c.AllowedRefTypes, refType) {
		return fmt.Errorf("%w: GitLab ref_type mismatch", ErrInvalidProfileClaims)
	}
	src, _ := claims["pipeline_source"].(string)
	if src == "" || !slices.Contains(c.AllowedPipelineSources, src) {
		return fmt.Errorf("%w: GitLab pipeline_source mismatch", ErrInvalidProfileClaims)
	}
	protectedVal, ok := claimBool(claims["ref_protected"])
	if !ok {
		return fmt.Errorf("%w: GitLab ref_protected claim missing or invalid", ErrInvalidProfileClaims)
	}
	if c.RequireRefProtected && !protectedVal {
		return fmt.Errorf("%w: GitLab ref_protected must be true", ErrInvalidProfileClaims)
	}
	return nil
}

func claimBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		if x == "true" {
			return true, true
		}
		if x == "false" {
			return false, true
		}
	}
	return false, false
}

func stringClaimFromMaps(claims map[string]any, topKey, nestedObj, nestedKey string) (string, bool) {
	if s, ok := claims[topKey].(string); ok && s != "" {
		return s, true
	}
	if obj, ok := claims[nestedObj].(map[string]any); ok {
		if s, ok := obj[nestedKey].(string); ok && s != "" {
			return s, true
		}
	}
	return "", false
}
