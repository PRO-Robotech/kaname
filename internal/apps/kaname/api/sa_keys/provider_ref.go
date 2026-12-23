// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package sa_keys

import (
	"context"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	corevalidate "github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// ProviderRefStore is the persistence port used by SAKeyService for R4
// PROVIDER_REF federated bindings (ADR-0004, kaname#1188).
type ProviderRefStore interface {
	IssueProviderRefBinding(ctx context.Context, in kanamepg.IssueProviderRefBindingInput) (workloadfed.SubjectBinding, error)
	RevokeProviderRefBinding(ctx context.Context, svaID domain.ServiceAccountID, credentialID domain.SAOAuthClientID, actor string, fenceRetention time.Duration) (workloadfed.SubjectFence, error)
	GetSubjectBindingsBySA(ctx context.Context, svaID domain.ServiceAccountID) (map[string]workloadfed.SubjectBinding, error)
	IsProviderRefCredential(ctx context.Context, svaID domain.ServiceAccountID, credentialID domain.SAOAuthClientID) (bool, error)
}

// ProviderRefIssueWriter commits a FEDERATED PROVIDER_REF credential and its
// federated_subject_bindings row through the enrolled protected SQL writer
// under full Grant policy enforcement (ADR-0005).
type ProviderRefIssueWriter interface {
	IssueProviderRefSAKey(
		ctx context.Context,
		actor domain.Subject,
		row domain.ServiceAccountOAuthClient,
		spec kanamepg.ProviderRefBindingSpec,
	) (domain.ServiceAccountOAuthClient, error)
}

// ProviderRefGrantChecker enforces the full SA Grant policy before committing
// a PROVIDER_REF credential on deployments with protected issuance enabled.
type ProviderRefGrantChecker interface {
	AuthorizeProviderRefIssue(ctx context.Context, actor domain.Subject, target domain.ServiceAccountID) error
}

var (
	_ ProviderRefStore       = (*kanamepg.WorkloadFederationRepo)(nil)
	_ ProviderRefIssueWriter = (*kanamepg.SAKeyIssueWriter)(nil)
)

func validateProviderRefIssueInput(in IssueInput, kind domain.CredentialKind) error {
	if len(in.TrustedSubjects) > 0 {
		return status.Error(codes.InvalidArgument, "trusted_subjects and federated_reference are mutually exclusive")
	}
	if kind != domain.CredentialKindFederated {
		return status.Error(codes.InvalidArgument, "federated_reference requires credential_kind CREDENTIAL_KIND_FEDERATED")
	}
	if len(declaredAudiences(in)) == 0 {
		return status.Error(codes.InvalidArgument, "audience: at least one output audience is required for federated_reference")
	}
	ref := in.FederatedReference
	if strings.TrimSpace(ref.GetProviderId()) == "" {
		return status.Error(codes.InvalidArgument, "federated_reference.provider_id is required")
	}
	if ref.GetPolicyVersion() < 1 {
		return status.Error(codes.InvalidArgument, "federated_reference.policy_version must be >= 1")
	}
	if strings.TrimSpace(ref.GetPolicyDigest()) == "" {
		return status.Error(codes.InvalidArgument, "federated_reference.policy_digest is required")
	}
	if strings.TrimSpace(ref.GetSubject()) == "" || len(ref.GetSubject()) > 512 {
		return status.Error(codes.InvalidArgument, "federated_reference.subject must be 1..512 bytes")
	}
	return nil
}

func (u *IssueSAKeyUseCase) doIssueProviderRef(
	ctx context.Context,
	keyID domain.SAOAuthClientID,
	in IssueInput,
	actor string,
) (*anypb.Any, error) {
	auds := declaredAudiences(in)
	name := corevalidate.NameOrDefault(in.Name, string(keyID))
	exp := u.resolveExpiry(in)
	ref := in.FederatedReference
	constraints := protoToProfileConstraints(ref)

	var persisted domain.ServiceAccountOAuthClient
	var binding workloadfed.SubjectBinding
	if u.requiresIssueWriter {
		switch {
		case u.providerRefWriter != nil:
			subject := grantpolicy.Actor(ctx)
			if string(subject.ID) != actor {
				return nil, authzguard.PermissionDenied()
			}
			row := domain.ServiceAccountOAuthClient{
				ID:                keyID,
				SvaID:             in.ServiceAccountID,
				Description:       domain.Description(in.Description),
				CreatedByUserID:   domain.UserID(in.CreatedByUserID),
				ExpiresAt:         exp,
				Name:              domain.OAuthClientName(name),
				Labels:            in.Labels,
				DeclaredAudiences: auds,
				CredentialKind:    domain.CredentialKindFederated,
			}
			var err error
			persisted, err = u.providerRefWriter.IssueProviderRefSAKey(ctx, subject, row, kanamepg.ProviderRefBindingSpec{
				ProviderID:    ref.GetProviderId(),
				PolicyVersion: ref.GetPolicyVersion(),
				PolicyDigest:  ref.GetPolicyDigest(),
				Subject:       ref.GetSubject(),
				Constraints:   constraints,
				NotAfter:      exp,
				ReplacesKeyID: in.ReplacesKeyID,
			})
			if err != nil {
				return nil, mapProviderRefErr(ctx, u, err)
			}
			binding = workloadfed.SubjectBinding{
				CredentialID:       string(persisted.ID),
				ProviderID:         ref.GetProviderId(),
				PolicyVersion:      ref.GetPolicyVersion(),
				PolicyDigest:       ref.GetPolicyDigest(),
				SvaID:              string(persisted.SvaID),
				Subject:            ref.GetSubject(),
				ProfileConstraints: constraints,
				NotAfter:           exp,
				ObjectRevision:     1,
				CreatedAt:          persisted.CreatedAt,
			}
		case u.providerRefGrant != nil:
			if u.workloadFed == nil {
				return nil, status.Error(codes.Unavailable, "workload federation store unavailable")
			}
			subject := grantpolicy.Actor(ctx)
			if string(subject.ID) != actor {
				return nil, authzguard.PermissionDenied()
			}
			if err := u.providerRefGrant.AuthorizeProviderRefIssue(ctx, subject, in.ServiceAccountID); err != nil {
				return nil, mapPGErrLogged(ctx, u.logger, "sa_keys.Issue.providerRefGrant", err)
			}
			var err error
			binding, err = u.workloadFed.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
				CredentialID:      keyID,
				SvaID:             in.ServiceAccountID,
				CreatedByUserID:   domain.UserID(in.CreatedByUserID),
				Name:              name,
				Description:       in.Description,
				DeclaredAudiences: auds,
				ExpiresAt:         exp,
				ProviderID:        ref.GetProviderId(),
				PolicyVersion:     ref.GetPolicyVersion(),
				PolicyDigest:      ref.GetPolicyDigest(),
				Subject:           ref.GetSubject(),
				Constraints:       constraints,
				NotAfter:          exp,
				ReplacesKeyID:     in.ReplacesKeyID,
				Actor:             actor,
			})
			if err != nil {
				return nil, mapProviderRefErr(ctx, u, err)
			}
			persisted = domain.ServiceAccountOAuthClient{
				ID:                keyID,
				SvaID:             in.ServiceAccountID,
				Description:       domain.Description(in.Description),
				CreatedByUserID:   domain.UserID(in.CreatedByUserID),
				CreatedAt:         binding.CreatedAt,
				ExpiresAt:         exp,
				Name:              domain.OAuthClientName(name),
				Labels:            in.Labels,
				DeclaredAudiences: auds,
				CredentialKind:    domain.CredentialKindFederated,
			}
		default:
			return nil, status.Error(codes.Unavailable, "protected provider_ref grant checker unavailable")
		}
	} else {
		if u.workloadFed == nil {
			return nil, status.Error(codes.Unavailable, "workload federation store unavailable")
		}
		if u.providerRefGrant != nil {
			subject := grantpolicy.Actor(ctx)
			if string(subject.ID) != actor {
				return nil, authzguard.PermissionDenied()
			}
			if err := u.providerRefGrant.AuthorizeProviderRefIssue(ctx, subject, in.ServiceAccountID); err != nil {
				return nil, mapPGErrLogged(ctx, u.logger, "sa_keys.Issue.providerRefGrant", err)
			}
		}
		var err error
		binding, err = u.workloadFed.IssueProviderRefBinding(ctx, kanamepg.IssueProviderRefBindingInput{
			CredentialID:      keyID,
			SvaID:             in.ServiceAccountID,
			CreatedByUserID:   domain.UserID(in.CreatedByUserID),
			Name:              name,
			Description:       in.Description,
			DeclaredAudiences: auds,
			ExpiresAt:         exp,
			ProviderID:        ref.GetProviderId(),
			PolicyVersion:     ref.GetPolicyVersion(),
			PolicyDigest:      ref.GetPolicyDigest(),
			Subject:           ref.GetSubject(),
			Constraints:       constraints,
			NotAfter:          exp,
			ReplacesKeyID:     in.ReplacesKeyID,
			Actor:             actor,
		})
		if err != nil {
			return nil, mapProviderRefErr(ctx, u, err)
		}
		persisted = domain.ServiceAccountOAuthClient{
			ID:                keyID,
			SvaID:             in.ServiceAccountID,
			Description:       domain.Description(in.Description),
			CreatedByUserID:   domain.UserID(in.CreatedByUserID),
			CreatedAt:         binding.CreatedAt,
			ExpiresAt:         exp,
			Name:              domain.OAuthClientName(name),
			Labels:            in.Labels,
			DeclaredAudiences: auds,
			CredentialKind:    domain.CredentialKindFederated,
		}
	}

	pbKey := saClientToProto(persisted)
	pbKey.FederatedReference = subjectBindingToProto(binding)

	resp := &iamv1.IssueSAKeyResponse{
		Key:           pbKey,
		ClientId:      string(keyID),
		ClientSecret:  "",
		PrivateKeyPem: "",
		PublicKeyPem:  "",
		Algorithm:     "",
		KeyId:         string(keyID),
		Audiences:     auds,
	}
	return anypb.New(resp)
}

func mapProviderRefErr(ctx context.Context, u *IssueSAKeyUseCase, err error) error {
	switch {
	case errors.Is(err, workloadfed.ErrPolicyDigestMismatch),
		errors.Is(err, workloadfed.ErrAccountMismatch),
		errors.Is(err, workloadfed.ErrReplacementMismatch),
		errors.Is(err, workloadfed.ErrInvalidProfileClaims),
		errors.Is(err, workloadfed.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, workloadfed.ErrChainInactive):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, workloadfed.ErrUnknownProvider),
		errors.Is(err, workloadfed.ErrUnknownBinding):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, workloadfed.ErrBindingAlreadyExists):
		return status.Error(codes.AlreadyExists, err.Error())
	default:
		return mapPGErrLogged(ctx, u.logger, "sa_keys.Issue.providerRef", err)
	}
}

func protoToProfileConstraints(ref *iamv1.FederatedReference) workloadfed.ProfileConstraints {
	if ref == nil {
		return workloadfed.ProfileConstraints{}
	}
	switch c := ref.GetConstraints().(type) {
	case *iamv1.FederatedReference_Kubernetes:
		if c.Kubernetes == nil {
			return workloadfed.ProfileConstraints{}
		}
		return workloadfed.ProfileConstraints{
			Kubernetes: &workloadfed.KubernetesConstraints{
				Namespace:          c.Kubernetes.GetNamespace(),
				ServiceAccountName: c.Kubernetes.GetServiceAccountName(),
				ServiceAccountUID:  c.Kubernetes.GetServiceAccountUid(),
			},
		}
	case *iamv1.FederatedReference_Iori:
		if c.Iori == nil {
			return workloadfed.ProfileConstraints{}
		}
		return workloadfed.ProfileConstraints{
			Iori: &workloadfed.IoriConstraints{
				ClusterID:         c.Iori.GetClusterId(),
				AccountID:         c.Iori.GetAccountId(),
				ApplicationID:     c.Iori.GetApplicationId(),
				NamespaceUID:      c.Iori.GetNamespaceUid(),
				ServiceAccountUID: c.Iori.GetServiceAccountUid(),
			},
		}
	case *iamv1.FederatedReference_GithubActions:
		if c.GithubActions == nil {
			return workloadfed.ProfileConstraints{}
		}
		return workloadfed.ProfileConstraints{
			GitHubActions: &workloadfed.GitHubActionsConstraints{
				RepositoryOwnerID:       c.GithubActions.GetRepositoryOwnerId(),
				RepositoryID:            c.GithubActions.GetRepositoryId(),
				AllowedRefs:             append([]string(nil), c.GithubActions.GetAllowedRefs()...),
				AllowedEnvironments:     append([]string(nil), c.GithubActions.GetAllowedEnvironments()...),
				RequireReusableWorkflow: c.GithubActions.GetRequireReusableWorkflow(),
				AllowedJobWorkflowRefs:  append([]string(nil), c.GithubActions.GetAllowedJobWorkflowRefs()...),
			},
		}
	case *iamv1.FederatedReference_GitlabCi:
		if c.GitlabCi == nil {
			return workloadfed.ProfileConstraints{}
		}
		return workloadfed.ProfileConstraints{
			GitLabCI: &workloadfed.GitLabCIConstraints{
				JobProjectID:           c.GitlabCi.GetJobProjectId(),
				AllowedRefs:            append([]string(nil), c.GitlabCi.GetAllowedRefs()...),
				AllowedRefTypes:        append([]string(nil), c.GitlabCi.GetAllowedRefTypes()...),
				AllowedPipelineSources: append([]string(nil), c.GitlabCi.GetAllowedPipelineSources()...),
				RequireRefProtected:    c.GitlabCi.GetRequireRefProtected(),
			},
		}
	default:
		return workloadfed.ProfileConstraints{}
	}
}

func subjectBindingToProto(b workloadfed.SubjectBinding) *iamv1.FederatedReference {
	out := &iamv1.FederatedReference{
		ProviderId:    b.ProviderID,
		PolicyVersion: b.PolicyVersion,
		PolicyDigest:  b.PolicyDigest,
		Subject:       b.Subject,
	}
	switch {
	case b.ProfileConstraints.Kubernetes != nil:
		k := b.ProfileConstraints.Kubernetes
		out.Constraints = &iamv1.FederatedReference_Kubernetes{
			Kubernetes: &iamv1.KubernetesConstraints{
				Namespace:          k.Namespace,
				ServiceAccountName: k.ServiceAccountName,
				ServiceAccountUid:  k.ServiceAccountUID,
			},
		}
	case b.ProfileConstraints.Iori != nil:
		i := b.ProfileConstraints.Iori
		out.Constraints = &iamv1.FederatedReference_Iori{
			Iori: &iamv1.IoriConstraints{
				ClusterId:         i.ClusterID,
				AccountId:         i.AccountID,
				ApplicationId:     i.ApplicationID,
				NamespaceUid:      i.NamespaceUID,
				ServiceAccountUid: i.ServiceAccountUID,
			},
		}
	case b.ProfileConstraints.GitHubActions != nil:
		g := b.ProfileConstraints.GitHubActions
		out.Constraints = &iamv1.FederatedReference_GithubActions{
			GithubActions: &iamv1.GitHubActionsConstraints{
				RepositoryOwnerId:       g.RepositoryOwnerID,
				RepositoryId:            g.RepositoryID,
				AllowedRefs:             append([]string(nil), g.AllowedRefs...),
				AllowedEnvironments:     append([]string(nil), g.AllowedEnvironments...),
				RequireReusableWorkflow: g.RequireReusableWorkflow,
				AllowedJobWorkflowRefs:  append([]string(nil), g.AllowedJobWorkflowRefs...),
			},
		}
	case b.ProfileConstraints.GitLabCI != nil:
		g := b.ProfileConstraints.GitLabCI
		out.Constraints = &iamv1.FederatedReference_GitlabCi{
			GitlabCi: &iamv1.GitLabCIConstraints{
				JobProjectId:           g.JobProjectID,
				AllowedRefs:            append([]string(nil), g.AllowedRefs...),
				AllowedRefTypes:        append([]string(nil), g.AllowedRefTypes...),
				AllowedPipelineSources: append([]string(nil), g.AllowedPipelineSources...),
				RequireRefProtected:    g.RequireRefProtected,
			},
		}
	}
	return out
}
