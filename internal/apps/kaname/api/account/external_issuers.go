// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// ExternalIssuerStore is the persistence port used by AccountService to read
// and mutate account-scoped R4 external workload issuers (ADR-0004).
type ExternalIssuerStore interface {
	ListExternalIssuers(ctx context.Context, accountID, providerID string, pageSize int, pageToken string) ([]workloadfed.ExternalIssuerDetails, string, error)
	CountNonRetiredIssuers(ctx context.Context, accountID string) (int64, error)
	CreateIssuerWithInitialKeys(ctx context.Context, issuer workloadfed.ExternalIssuer, policy workloadfed.IssuerPolicy, initialKeys []workloadfed.IssuerKey, actor string) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error)
	PreparePolicyWithETag(ctx context.Context, policy workloadfed.IssuerPolicy, expectedETag string, initialKeys []workloadfed.IssuerKey, actor string) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error)
	RevokeIssuerKeyWithETag(ctx context.Context, providerID, accountID, keyID, reason, expectedETag, actor string, retainDuration time.Duration) (workloadfed.ExternalIssuer, workloadfed.KeyRevocation, error)
	DisableIssuerWithETag(ctx context.Context, providerID, accountID, expectedETag, actor string) (workloadfed.ExternalIssuer, error)
	RetireIssuerWithETag(ctx context.Context, providerID, accountID, expectedETag, actor string) (workloadfed.ExternalIssuer, error)
}

var _ ExternalIssuerStore = (*kanamepg.WorkloadFederationRepo)(nil)

func maskContainsExternalIssuer(mask []string) bool {
	for _, p := range mask {
		if p == "external_issuer_change" || p == "externalIssuerChange" {
			return true
		}
	}
	return false
}

func (u *UpdateAccountUseCase) executeExternalIssuerChange(ctx context.Context, in UpdateAccountInput) (*operations.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	if err := shared.ValidateAccountID(string(in.ID)); err != nil {
		return nil, err
	}
	// external_issuer_change must be mutated in isolation (no mixed account fields).
	if len(in.UpdateMask) != 1 || !maskContainsExternalIssuer(in.UpdateMask) {
		return nil, shared.InvalidArg("update_mask", "external_issuer_change requires update_mask=[\"external_issuer_change\"] exclusively")
	}
	if in.Name != nil || in.Description != nil || len(in.Labels) > 0 || len(in.AccessLabels) > 0 {
		return nil, shared.InvalidArg("external_issuer_change", "cannot combine external_issuer_change with other account fields")
	}
	if in.ExternalIssuerChange == nil || in.ExternalIssuerChange.GetCommand() == nil {
		return nil, shared.InvalidArg("external_issuer_change", "external_issuer_change command is required")
	}

	// Privileged human-only gate: machine principals are explicitly refused.
	principal := operations.PrincipalFromContext(ctx)
	if principal.Type != "user" {
		return nil, authzguard.PermissionDenied()
	}

	// ACR2 step-up enforcement (emits RFC 9470 PreconditionFailure for ACR1).
	if err := authzguard.RequireTrustedACR(ctx, "2"); err != nil {
		return nil, err
	}

	rd, err := u.repo.Reader(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}
	current, err := rd.Accounts().Get(ctx, in.ID)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, shared.MapRepoErr(err)
	}

	// Only Account owner or cluster system_admin may mutate external issuers
	// (delegated editor/admin are intentionally refused per 01-account-issuers.md).
	if !authzguard.IsSelf(ctx, "user", string(current.OwnerUserID)) {
		admin, azErr := authzguard.IsClusterAdminE(ctx, u.relations)
		if azErr != nil {
			return nil, authzguard.AuthzBackendUnavailable()
		}
		if !admin {
			return nil, authzguard.PermissionDenied()
		}
	}

	if u.workloadFed == nil {
		return nil, status.Error(codes.Unavailable, "workload federation store unavailable")
	}

	actor := authzguard.PrincipalUserID(ctx)
	result, err := u.applyExternalIssuerCommand(ctx, string(in.ID), in.ExternalIssuerChange, actor)
	if err != nil {
		return nil, mapWorkloadFedErr(err)
	}

	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Update account %s external issuer", in.ID),
		&iamv1.UpdateAccountMetadata{AccountId: string(in.ID)},
	)
	if err != nil {
		return nil, err
	}
	if err := u.opsRepo.Create(ctx, op); err != nil {
		return nil, err
	}

	acctPb, err := marshalAccountToPb(current)
	if err != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	acctPb.ExternalIssuerChangeResult = result
	respAny, err := anypb.New(acctPb)
	if err != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	_ = u.opsRepo.MarkDone(ctx, op.ID, respAny)
	op.Done = true
	op.Response = respAny
	return &op, nil
}

func (u *UpdateAccountUseCase) applyExternalIssuerCommand(
	ctx context.Context,
	accountID string,
	change *iamv1.ExternalIssuerChange,
	actor string,
) (*iamv1.ExternalIssuerChangeResult, error) {
	switch cmd := change.GetCommand().(type) {
	case *iamv1.ExternalIssuerChange_Create:
		c := cmd.Create
		if c == nil || strings.TrimSpace(c.GetName()) == "" || strings.TrimSpace(c.GetIssuer()) == "" {
			return nil, fmt.Errorf("%w: create requires name and issuer", workloadfed.ErrInvalidArgument)
		}
		prof := workloadfed.Profile(c.GetProfile())
		mode := workloadfed.TrustMode(c.GetTrustMode())
		if !prof.Valid() || !mode.Valid() {
			return nil, fmt.Errorf("%w: invalid profile or trust_mode", workloadfed.ErrInvalidArgument)
		}
		pinnedKeys, err := protoKeysToDomain(c.GetPinnedKeys())
		if err != nil {
			return nil, err
		}
		if mode == workloadfed.TrustModePinned && len(pinnedKeys) == 0 {
			return nil, fmt.Errorf("%w: PINNED trust_mode requires pinned_keys", workloadfed.ErrInvalidArgument)
		}
		iss, pol, err := u.workloadFed.CreateIssuerWithInitialKeys(ctx,
			workloadfed.ExternalIssuer{
				AccountID: accountID,
				Name:      c.GetName(),
				Issuer:    c.GetIssuer(),
				Profile:   prof,
				NotAfter:  protoTimestampPtr(c.GetNotAfter()),
			},
			workloadfed.IssuerPolicy{
				AccountID:                accountID,
				Version:                  1,
				TrustMode:                mode,
				SourceConfig:             stringMapToAny(c.GetSourceConfig()),
				AllowedAlgorithms:        append([]string(nil), c.GetAllowedAlgorithms()...),
				MaxJWTLifetimeSeconds:    int(c.GetMaxJwtLifetimeSeconds()),
				MaxAccessTokenTTLSeconds: int(c.GetMaxAccessTokenTtlSeconds()),
				NotAfter:                 protoTimestampPtr(c.GetNotAfter()),
			},
			pinnedKeys,
			actor,
		)
		if err != nil {
			return nil, err
		}
		return &iamv1.ExternalIssuerChangeResult{
			ProviderId:        iss.ID,
			State:             string(iss.State),
			Etag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
			PolicyVersion:     pol.Version,
			PolicyDigest:      pol.Digest,
		}, nil

	case *iamv1.ExternalIssuerChange_PreparePolicy:
		c := cmd.PreparePolicy
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" {
			return nil, fmt.Errorf("%w: prepare_policy requires provider_id and expected_etag", workloadfed.ErrInvalidArgument)
		}
		mode := workloadfed.TrustMode(c.GetTrustMode())
		if !mode.Valid() {
			return nil, fmt.Errorf("%w: invalid trust_mode", workloadfed.ErrInvalidArgument)
		}
		pinnedKeys, err := protoKeysToDomain(c.GetPinnedKeys())
		if err != nil {
			return nil, err
		}
		if mode == workloadfed.TrustModePinned && len(pinnedKeys) == 0 {
			return nil, fmt.Errorf("%w: PINNED trust_mode requires pinned_keys", workloadfed.ErrInvalidArgument)
		}
		iss, pol, err := u.workloadFed.PreparePolicyWithETag(ctx,
			workloadfed.IssuerPolicy{
				ProviderID:               c.GetProviderId(),
				AccountID:                accountID,
				TrustMode:                mode,
				SourceConfig:             stringMapToAny(c.GetSourceConfig()),
				AllowedAlgorithms:        append([]string(nil), c.GetAllowedAlgorithms()...),
				MaxJWTLifetimeSeconds:    int(c.GetMaxJwtLifetimeSeconds()),
				MaxAccessTokenTTLSeconds: int(c.GetMaxAccessTokenTtlSeconds()),
				NotAfter:                 protoTimestampPtr(c.GetNotAfter()),
			},
			c.GetExpectedEtag(),
			pinnedKeys,
			actor,
		)
		if err != nil {
			return nil, err
		}
		return &iamv1.ExternalIssuerChangeResult{
			ProviderId:        iss.ID,
			State:             string(iss.State),
			Etag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
			PolicyVersion:     pol.Version,
			PolicyDigest:      pol.Digest,
		}, nil

	case *iamv1.ExternalIssuerChange_RevokeKey:
		c := cmd.RevokeKey
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" || strings.TrimSpace(c.GetKeyId()) == "" {
			return nil, fmt.Errorf("%w: revoke_key requires provider_id, expected_etag, and key_id", workloadfed.ErrInvalidArgument)
		}
		iss, rev, err := u.workloadFed.RevokeIssuerKeyWithETag(
			ctx, c.GetProviderId(), accountID, c.GetKeyId(), c.GetReason(), c.GetExpectedEtag(), actor, 24*time.Hour,
		)
		if err != nil {
			return nil, err
		}
		return &iamv1.ExternalIssuerChangeResult{
			ProviderId:        iss.ID,
			State:             string(iss.State),
			Etag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
			RevokedKeyId:      rev.KeyID,
		}, nil

	case *iamv1.ExternalIssuerChange_Disable:
		c := cmd.Disable
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" {
			return nil, fmt.Errorf("%w: disable requires provider_id and expected_etag", workloadfed.ErrInvalidArgument)
		}
		iss, err := u.workloadFed.DisableIssuerWithETag(ctx, c.GetProviderId(), accountID, c.GetExpectedEtag(), actor)
		if err != nil {
			return nil, err
		}
		return &iamv1.ExternalIssuerChangeResult{
			ProviderId:        iss.ID,
			State:             string(iss.State),
			Etag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
		}, nil

	case *iamv1.ExternalIssuerChange_Retire:
		c := cmd.Retire
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" {
			return nil, fmt.Errorf("%w: retire requires provider_id and expected_etag", workloadfed.ErrInvalidArgument)
		}
		iss, err := u.workloadFed.RetireIssuerWithETag(ctx, c.GetProviderId(), accountID, c.GetExpectedEtag(), actor)
		if err != nil {
			return nil, err
		}
		return &iamv1.ExternalIssuerChangeResult{
			ProviderId:        iss.ID,
			State:             string(iss.State),
			Etag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
		}, nil

	default:
		return nil, fmt.Errorf("%w: unknown external_issuer_change command", workloadfed.ErrInvalidArgument)
	}
}

func externalIssuersToPb(items []workloadfed.ExternalIssuerDetails, nextToken string) *iamv1.ExternalIssuerPage {
	pbItems := make([]*iamv1.ExternalIssuer, 0, len(items))
	for _, det := range items {
		iss := det.Issuer
		pbIss := &iamv1.ExternalIssuer{
			Id:                  iss.ID,
			AccountId:           iss.AccountID,
			Name:                iss.Name,
			Issuer:              iss.Issuer,
			Profile:             string(iss.Profile),
			AssertionAudience:   iss.AssertionAudience,
			State:               string(iss.State),
			Etag:                iss.ETag,
			ObjectRevision:      iss.ObjectRevision,
			NotAfter:            timePtrToProto(iss.NotAfter),
			DisabledAt:          timePtrToProto(iss.DisabledAt),
			RetiredAt:           timePtrToProto(iss.RetiredAt),
			CreatedAt:           timestamppb.New(iss.CreatedAt),
			UpdatedAt:           timestamppb.New(iss.UpdatedAt),
			ActiveBindingsCount: det.ActiveBindings,
		}
		for _, p := range det.Policies {
			srcStr := make(map[string]string, len(p.SourceConfig))
			for k, v := range p.SourceConfig {
				if s, ok := v.(string); ok {
					srcStr[k] = s
				}
			}
			pbIss.Policies = append(pbIss.Policies, &iamv1.ExternalIssuerPolicy{
				Version:                  p.Version,
				Digest:                   p.Digest,
				TrustMode:                string(p.TrustMode),
				AllowedAlgorithms:        append([]string(nil), p.AllowedAlgorithms...),
				MaxJwtLifetimeSeconds:    int32(p.MaxJWTLifetimeSeconds),
				MaxAccessTokenTtlSeconds: int32(p.MaxAccessTokenTTLSeconds),
				ActiveGeneration:         p.ActiveGeneration,
				NotAfter:                 timePtrToProto(p.NotAfter),
				CreatedAt:                timestamppb.New(p.CreatedAt),
				SourceConfig:             srcStr,
			})
		}
		for _, k := range det.Keys {
			pbIss.Keys = append(pbIss.Keys, &iamv1.ExternalIssuerKeySummary{
				Id:               k.ID,
				Kid:              k.KID,
				ThumbprintSha256: k.ThumbprintSHA256,
				Algorithm:        k.Algorithm,
				Revoked:          det.RevokedKeyIDs[k.ID],
				NotBefore:        timePtrToProto(k.NotBefore),
				NotAfter:         timePtrToProto(k.NotAfter),
				CreatedAt:        timestamppb.New(k.CreatedAt),
			})
		}
		pbItems = append(pbItems, pbIss)
	}
	return &iamv1.ExternalIssuerPage{
		Items:         pbItems,
		NextPageToken: nextToken,
	}
}

func mapWorkloadFedErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, workloadfed.ErrETagMismatch), errors.Is(err, workloadfed.ErrGenerationConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, workloadfed.ErrRetirePrecondition),
		errors.Is(err, workloadfed.ErrChainInactive),
		errors.Is(err, workloadfed.ErrKeyMaterialRevoked),
		errors.Is(err, workloadfed.ErrKeyMaterialConflict):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, workloadfed.ErrUnknownProvider), errors.Is(err, workloadfed.ErrUnknownKey):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, workloadfed.ErrInvalidArgument), errors.Is(err, workloadfed.ErrAccountMismatch):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return shared.MapRepoErr(err)
	}
}

func protoKeysToDomain(in []*iamv1.ExternalIssuerPublicKeyInput) ([]workloadfed.IssuerKey, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]workloadfed.IssuerKey, 0, len(in))
	for _, k := range in {
		if k == nil || strings.TrimSpace(k.GetKid()) == "" || strings.TrimSpace(k.GetAlgorithm()) == "" || strings.TrimSpace(k.GetPublicKeyPem()) == "" {
			return nil, fmt.Errorf("%w: pinned key requires kid, algorithm, and public_key_pem", workloadfed.ErrInvalidArgument)
		}
		out = append(out, workloadfed.IssuerKey{
			KID:          k.GetKid(),
			Algorithm:    k.GetAlgorithm(),
			PublicKeyPEM: k.GetPublicKeyPem(),
			NotBefore:    protoTimestampPtr(k.GetNotBefore()),
			NotAfter:     protoTimestampPtr(k.GetNotAfter()),
		})
	}
	return out, nil
}

func stringMapToAny(m map[string]string) map[string]any {
	if len(m) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func protoTimestampPtr(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	t := ts.AsTime().UTC()
	return &t
}

func timePtrToProto(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(t.UTC())
}
