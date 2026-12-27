// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/refusaldomain"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// ExternalIssuerStore is the persistence port used by AccountService to read
// and mutate account-scoped R4 external workload issuers (ADR-0004/0006).
type ExternalIssuerStore interface {
	ListExternalIssuers(ctx context.Context, accountID, providerID string, pageSize int, pageToken string) ([]workloadfed.ExternalIssuerDetails, string, error)
	CountNonRetiredIssuers(ctx context.Context, accountID string) (int64, error)
	CreateIssuerWithInitialKeys(ctx context.Context, issuer workloadfed.ExternalIssuer, policy workloadfed.IssuerPolicy, initialKeys []workloadfed.IssuerKey, actor string) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error)
	PreparePolicyWithETag(ctx context.Context, policy workloadfed.IssuerPolicy, expectedETag string, initialKeys []workloadfed.IssuerKey, actor string) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error)
	RevokeIssuerKeyWithETag(ctx context.Context, providerID, accountID, keyID, reason, expectedETag, actor string, retainDuration time.Duration) (workloadfed.ExternalIssuer, workloadfed.KeyRevocation, error)
	DisableIssuerWithETag(ctx context.Context, providerID, accountID, expectedETag, actor string) (workloadfed.ExternalIssuer, error)
	RetireIssuerWithETag(ctx context.Context, providerID, accountID, expectedETag, actor string) (workloadfed.ExternalIssuer, error)
}

// AtomicExternalIssuerStore is an optional transactional upgrade implemented by
// PostgreSQL repositories to commit external_issuer_change mutations, audit,
// Operation completion, and idempotency records in one transaction (ADR-0006).
type AtomicExternalIssuerStore interface {
	LookupExternalIssuerCommandIdempotency(ctx context.Context, accountID, actorUserID string, requestKey [32]byte) (operationID string, requestDigest [32]byte, found bool, err error)
	ExecuteExternalIssuerCommandAtomic(ctx context.Context, req workloadfed.ExternalIssuerCommandRequest, buildResponse func(workloadfed.ExternalIssuerCommandOutcome) (respType string, respData []byte, err error)) (outcome workloadfed.ExternalIssuerCommandOutcome, existingOpID string, err error)
}

var externalIssuerIdempotencyKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

const (
	externalIssuerCursorPrefix = "ei1."
	maxExternalIssuerCursorLen = 1024
)

func maskContainsExternalIssuer(mask []string) bool {
	for _, p := range mask {
		if p == "external_issuer_change" || p == "externalIssuerChange" {
			return true
		}
	}
	return false
}

func resolveExternalIssuerIdempotencyKey(ctx context.Context, change *iamv1.ExternalIssuerChange) (string, error) {
	bodyKey := strings.TrimSpace(change.GetIdempotencyKey())
	var hdrKey string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		vals := md.Get("idempotency-key")
		if len(vals) > 1 {
			return "", shared.InvalidArg("idempotency_key", "duplicate idempotency-key metadata")
		}
		if len(vals) == 1 {
			hdrKey = strings.TrimSpace(vals[0])
		}
	}
	if bodyKey != "" && hdrKey != "" && bodyKey != hdrKey {
		return "", shared.InvalidArg("idempotency_key", "idempotency_key in request body and metadata differ")
	}
	key := bodyKey
	if key == "" {
		key = hdrKey
	}
	if key == "" {
		return "", shared.InvalidArg("idempotency_key", "idempotency_key is required")
	}
	if !externalIssuerIdempotencyKeyRE.MatchString(key) {
		return "", shared.InvalidArg("idempotency_key", "idempotency_key must match ^[A-Za-z0-9_-]{1,128}$")
	}
	return key, nil
}

func buildExternalIssuerCommandRequest(
	accountID, actor string,
	change *iamv1.ExternalIssuerChange,
) (workloadfed.ExternalIssuerCommandRequest, error) {
	req := workloadfed.ExternalIssuerCommandRequest{
		AccountID:   accountID,
		ActorUserID: actor,
	}
	switch cmd := change.GetCommand().(type) {
	case *iamv1.ExternalIssuerChange_Create:
		c := cmd.Create
		if c == nil || strings.TrimSpace(c.GetName()) == "" || strings.TrimSpace(c.GetIssuer()) == "" {
			return req, fmt.Errorf("%w: create requires name and issuer", workloadfed.ErrInvalidArgument)
		}
		prof := workloadfed.Profile(c.GetProfile())
		mode := workloadfed.TrustMode(c.GetTrustMode())
		if !prof.Valid() || !mode.Valid() {
			return req, fmt.Errorf("%w: invalid profile or trust_mode", workloadfed.ErrInvalidArgument)
		}
		pinnedKeys, err := protoKeysToDomain(c.GetPinnedKeys())
		if err != nil {
			return req, err
		}
		if mode == workloadfed.TrustModePinned && len(pinnedKeys) == 0 {
			return req, fmt.Errorf("%w: PINNED trust_mode requires pinned_keys", workloadfed.ErrInvalidArgument)
		}
		req.Kind = workloadfed.CommandCreateIssuer
		req.Issuer = workloadfed.ExternalIssuer{
			AccountID: accountID,
			Name:      c.GetName(),
			Purpose:   workloadfed.PurposeWorkload,
			Issuer:    c.GetIssuer(),
			Profile:   prof,
			NotAfter:  protoTimestampPtr(c.GetNotAfter()),
		}
		req.Policy = workloadfed.IssuerPolicy{
			AccountID:                accountID,
			Version:                  1,
			TrustMode:                mode,
			SourceConfig:             stringMapToAny(c.GetSourceConfig()),
			AllowedAlgorithms:        append([]string(nil), c.GetAllowedAlgorithms()...),
			MaxJWTLifetimeSeconds:    int(c.GetMaxJwtLifetimeSeconds()),
			MaxAccessTokenTTLSeconds: int(c.GetMaxAccessTokenTtlSeconds()),
			NotAfter:                 protoTimestampPtr(c.GetNotAfter()),
		}
		req.InitialKeys = pinnedKeys
		return req, nil

	case *iamv1.ExternalIssuerChange_PreparePolicy:
		c := cmd.PreparePolicy
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" {
			return req, fmt.Errorf("%w: prepare_policy requires provider_id and expected_etag", workloadfed.ErrInvalidArgument)
		}
		mode := workloadfed.TrustMode(c.GetTrustMode())
		if !mode.Valid() {
			return req, fmt.Errorf("%w: invalid trust_mode", workloadfed.ErrInvalidArgument)
		}
		pinnedKeys, err := protoKeysToDomain(c.GetPinnedKeys())
		if err != nil {
			return req, err
		}
		if mode == workloadfed.TrustModePinned && len(pinnedKeys) == 0 {
			return req, fmt.Errorf("%w: PINNED trust_mode requires pinned_keys", workloadfed.ErrInvalidArgument)
		}
		req.Kind = workloadfed.CommandPreparePolicy
		req.ProviderID = c.GetProviderId()
		req.ExpectedETag = c.GetExpectedEtag()
		req.Policy = workloadfed.IssuerPolicy{
			ProviderID:               c.GetProviderId(),
			AccountID:                accountID,
			TrustMode:                mode,
			SourceConfig:             stringMapToAny(c.GetSourceConfig()),
			AllowedAlgorithms:        append([]string(nil), c.GetAllowedAlgorithms()...),
			MaxJWTLifetimeSeconds:    int(c.GetMaxJwtLifetimeSeconds()),
			MaxAccessTokenTTLSeconds: int(c.GetMaxAccessTokenTtlSeconds()),
			NotAfter:                 protoTimestampPtr(c.GetNotAfter()),
		}
		req.InitialKeys = pinnedKeys
		return req, nil

	case *iamv1.ExternalIssuerChange_RevokeKey:
		c := cmd.RevokeKey
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" || strings.TrimSpace(c.GetKeyId()) == "" {
			return req, fmt.Errorf("%w: revoke_key requires provider_id, expected_etag, and key_id", workloadfed.ErrInvalidArgument)
		}
		req.Kind = workloadfed.CommandRevokeKey
		req.ProviderID = c.GetProviderId()
		req.ExpectedETag = c.GetExpectedEtag()
		req.KeyID = c.GetKeyId()
		req.Reason = c.GetReason()
		req.RetainPeriod = 24 * time.Hour
		return req, nil

	case *iamv1.ExternalIssuerChange_Disable:
		c := cmd.Disable
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" {
			return req, fmt.Errorf("%w: disable requires provider_id and expected_etag", workloadfed.ErrInvalidArgument)
		}
		req.Kind = workloadfed.CommandDisableIssuer
		req.ProviderID = c.GetProviderId()
		req.ExpectedETag = c.GetExpectedEtag()
		return req, nil

	case *iamv1.ExternalIssuerChange_Retire:
		c := cmd.Retire
		if c == nil || strings.TrimSpace(c.GetProviderId()) == "" || strings.TrimSpace(c.GetExpectedEtag()) == "" {
			return req, fmt.Errorf("%w: retire requires provider_id and expected_etag", workloadfed.ErrInvalidArgument)
		}
		req.Kind = workloadfed.CommandRetireIssuer
		req.ProviderID = c.GetProviderId()
		req.ExpectedETag = c.GetExpectedEtag()
		return req, nil

	default:
		return req, fmt.Errorf("%w: unknown external_issuer_change command", workloadfed.ErrInvalidArgument)
	}
}

func outcomeToChangeResult(o workloadfed.ExternalIssuerCommandOutcome) *iamv1.ExternalIssuerChangeResult {
	return &iamv1.ExternalIssuerChangeResult{
		ProviderId:        o.ProviderID,
		State:             string(o.State),
		Etag:              o.ETag,
		ObjectRevision:    o.ObjectRevision,
		AssertionAudience: o.AssertionAudience,
		PolicyVersion:     o.PolicyVersion,
		PolicyDigest:      o.PolicyDigest,
		RevokedKeyId:      o.RevokedKeyID,
	}
}

func preparedPolicyVersion(op *operations.Operation, providerID string) int64 {
	if op == nil || !op.Done || op.Response == nil {
		return 0
	}
	var idp iamv1.IdentityProvider
	if op.Response.MessageIs(&idp) && op.Response.UnmarshalTo(&idp) == nil && idp.GetId() == providerID {
		if policies := idp.GetWorkload().GetPolicies(); len(policies) == 1 {
			return policies[0].GetVersion()
		}
	}
	var account iamv1.Account
	if op.Response.MessageIs(&account) && op.Response.UnmarshalTo(&account) == nil {
		if result := account.GetExternalIssuerChangeResult(); result.GetProviderId() == providerID {
			return result.GetPolicyVersion()
		}
	}
	return 0
}

// Compute the digest of the effective compatible policy. On replay the
// immutable policy version of that operation supplies the inherited trust,
// even if a subsequent operation changed the provider's current origins.
func (u *UpdateAccountUseCase) externalIssuerCommandDigest(ctx context.Context, req workloadfed.ExternalIssuerCommandRequest, replay *operations.Operation) ([32]byte, error) {
	if req.Kind != workloadfed.CommandPreparePolicy || req.Policy.TrustMode != workloadfed.TrustModeOIDCJWKS {
		return workloadfed.ComputeCommandDigest(req)
	}
	items, _, err := u.workloadFed.ListExternalIssuers(ctx, req.AccountID, req.ProviderID, 1, "")
	if err != nil {
		return [32]byte{}, err
	}
	if len(items) != 1 || items[0].Issuer.ID != req.ProviderID {
		return [32]byte{}, workloadfed.ErrUnknownProvider
	}
	issuer := items[0].Issuer
	trust, profile := issuer.TransportTrust, issuer.VerificationProfileID
	if replay != nil {
		version := preparedPolicyVersion(replay, req.ProviderID)
		for _, policy := range items[0].Policies {
			if policy.Version == version {
				trust, profile = policy.TransportTrust, policy.VerificationProfileID
				break
			}
		}
	}
	if trust.HasCustomCA() || profile != "" {
		return [32]byte{}, workloadfed.ErrLegacyFieldLoss
	}
	discovery := workloadfed.DiscoveryOriginURL(issuer.Issuer, req.Policy.SourceConfig)
	if len(trust.Origins) > 0 {
		if _, err := trust.OriginPolicy(discovery); err != nil {
			return [32]byte{}, err
		}
	}
	req.Policy.TransportTrust, err = workloadfed.NormalizeTransportTrust(trust, discovery, true)
	if err != nil {
		return [32]byte{}, err
	}
	return workloadfed.ComputeCommandDigest(req)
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

	idempotencyKey, err := resolveExternalIssuerIdempotencyKey(ctx, in.ExternalIssuerChange)
	if err != nil {
		return nil, err
	}

	// Privileged human-only gate with ACR2 step-up enforcement on BOTH direct
	// presented-credential (:9098/:9090) and trusted-forwarder (:9091) paths
	// (emits RFC 9470 PreconditionFailure for ACR1; machine principals refused).
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return nil, err
	}
	if principal.Type != "user" {
		return nil, authzguard.PermissionDenied()
	}
	if err := u.checkExternalIssuerFreshness(ctx, principal.ID); err != nil {
		return nil, mapWorkloadFedErr(err)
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

	// Only Account owner (with active Account.Update) or cluster system_admin
	// may mutate WORKLOAD external issuers (delegated editor/admin are refused
	// per kaname#1185 and 01-account-issuers.md).
	subject := "user:" + principal.ID
	isOwner := authzguard.IsSelf(ctx, "user", string(current.OwnerUserID))
	if !isOwner {
		admin, azErr := authzguard.IsClusterAdminE(ctx, u.relations)
		if azErr != nil {
			return nil, authzguard.AuthzBackendUnavailable()
		}
		if !admin {
			return nil, authzguard.PermissionDenied()
		}
	} else if u.relations != nil {
		canUpdate, azErr := authzguard.AllowsVerb(ctx, u.relations, "v_update", "account", string(in.ID))
		if azErr != nil {
			return nil, authzguard.AuthzBackendUnavailable()
		}
		if !canUpdate {
			return nil, authzguard.PermissionDenied()
		}
	}

	if u.workloadFed == nil {
		return nil, status.Error(codes.Unavailable, "workload federation store unavailable")
	}

	actor := authzguard.PrincipalUserID(ctx)
	cmdReq, err := buildExternalIssuerCommandRequest(string(in.ID), actor, in.ExternalIssuerChange)
	if err != nil {
		return nil, mapWorkloadFedErr(err)
	}
	cmdReq.FromLegacyAccountAPI = true
	cmdReq.RequireOwnerOrSuperAdmin = true
	cmdReq.VerifyAuthorityInTx = func(txCtx context.Context, isAccountOwner bool) error {
		if u.relations == nil {
			if isAccountOwner {
				return nil
			}
			return workloadfed.ErrAuthorityLost
		}
		if isAccountOwner {
			canUpdate, azErr := authzguard.AllowsVerb(txCtx, u.relations, "v_update", "account", string(in.ID))
			if azErr == nil && canUpdate {
				return nil
			}
			return workloadfed.ErrAuthorityLost
		}
		admin, azErr := authzguard.SubjectIsClusterAdminPlainE(txCtx, u.relations, subject)
		if azErr != nil || !admin {
			return workloadfed.ErrAuthorityLost
		}
		return nil
	}
	cmdReq.VerifyFreshnessInTx = func(txCtx context.Context) error {
		return u.checkExternalIssuerFreshness(txCtx, principal.ID)
	}

	legacyDigest, derr := shared.PreviousFederationRequestDigest(in.ExternalIssuerChange, cmdReq.Kind, string(in.ID), true)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	cmdReq.HasIdempotencyKey = true
	cmdReq.RequestKey = sha256.Sum256([]byte(idempotencyKey))
	cmdReq.LegacyRequestDigest = legacyDigest
	if cmdReq.Kind == workloadfed.CommandPreparePolicy && cmdReq.Policy.TrustMode == workloadfed.TrustModeOIDCJWKS {
		cmdReq.PreviousCanonicalDigest, derr = workloadfed.ComputeCommandDigest(cmdReq)
		if derr != nil {
			return nil, status.Error(codes.Internal, "internal error")
		}
	}

	atomicStore, hasAtomic := u.workloadFed.(AtomicExternalIssuerStore)
	var replay *operations.Operation
	var savedDigest [32]byte
	if hasAtomic {
		existingOpID, storedDigest, found, lerr := atomicStore.LookupExternalIssuerCommandIdempotency(
			ctx, string(in.ID), actor, cmdReq.RequestKey,
		)
		if lerr != nil {
			return nil, mapWorkloadFedErr(lerr)
		}
		if found {
			existingOp, gerr := u.opsRepo.Get(ctx, existingOpID)
			if gerr != nil || existingOp == nil {
				return nil, status.Error(codes.Unavailable, "failed to load idempotent operation")
			}
			if cmdReq.MatchesRequestDigest(storedDigest, existingOp.Metadata.MessageIs(&iamv1.UpdateAccountMetadata{})) {
				return existingOp, nil
			}
			replay, savedDigest = existingOp, storedDigest
		}
	}
	digest, derr := u.externalIssuerCommandDigest(ctx, cmdReq, replay)
	if replay != nil {
		if derr != nil || digest != savedDigest {
			return nil, status.Error(codes.AlreadyExists, workloadfed.ErrIdempotencyConflict.Error())
		}
		return replay, nil
	}
	if derr != nil {
		return nil, mapWorkloadFedErr(derr)
	}
	cmdReq.RequestDigest = digest

	// Create Operation BEFORE mutating issuer state so every committed change
	// has a durable Operation identity (ADR-0006, FR-IAM-23).
	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Update account %s external issuer", in.ID),
		&iamv1.UpdateAccountMetadata{AccountId: string(in.ID)},
	)
	if err != nil {
		return nil, err
	}
	if err := shared.PrepareFederationOperation(ctx, u.opsRepo, atomicStore, &cmdReq, op); err != nil {
		return nil, err
	}
	cmdReq.OperationID = op.ID

	if hasAtomic {
		var builtResp *anypb.Any
		_, existingOpID, aerr := atomicStore.ExecuteExternalIssuerCommandAtomic(
			ctx,
			cmdReq,
			func(outcome workloadfed.ExternalIssuerCommandOutcome) (string, []byte, error) {
				acctPb, merr := marshalAccountToPb(current)
				if merr != nil {
					return "", nil, merr
				}
				acctPb.ExternalIssuerChangeResult = outcomeToChangeResult(outcome)
				respAny, anerr := anypb.New(acctPb)
				if anerr != nil {
					return "", nil, anerr
				}
				builtResp = respAny
				return respAny.GetTypeUrl(), respAny.GetValue(), nil
			},
		)
		if aerr != nil {
			mapped := mapWorkloadFedErr(aerr)
			_ = u.opsRepo.MarkError(ctx, op.ID, status.Convert(mapped).Proto())
			return nil, mapped
		}
		if existingOpID != "" {
			// A concurrent identical request won the idempotency lock first.
			if cmdReq.AdmitOperation == nil {
				_ = u.opsRepo.MarkError(ctx, op.ID, status.New(codes.Aborted, "superseded by concurrent idempotent operation").Proto())
			}
			existingOp, gerr := u.opsRepo.Get(ctx, existingOpID)
			if gerr != nil {
				return nil, status.Error(codes.Unavailable, "failed to load idempotent operation")
			}
			return existingOp, nil
		}
		op.Done = true
		op.Response = builtResp
		return &op, nil
	}

	// Non-atomic store fallback (unit-test doubles): Operation is already created
	// above; MarkDone errors are NEVER ignored.
	result, err := u.applyExternalIssuerCommand(ctx, cmdReq)
	if err != nil {
		mapped := mapWorkloadFedErr(err)
		_ = u.opsRepo.MarkError(ctx, op.ID, status.Convert(mapped).Proto())
		return nil, mapped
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
	if err := u.opsRepo.MarkDone(ctx, op.ID, respAny); err != nil {
		return nil, status.Error(codes.Unavailable, "failed to finalize operation")
	}
	op.Done = true
	op.Response = respAny
	return &op, nil
}

func (u *UpdateAccountUseCase) applyExternalIssuerCommand(
	ctx context.Context,
	req workloadfed.ExternalIssuerCommandRequest,
) (*iamv1.ExternalIssuerChangeResult, error) {
	switch req.Kind {
	case workloadfed.CommandCreateIssuer:
		iss, pol, err := u.workloadFed.CreateIssuerWithInitialKeys(ctx, req.Issuer, req.Policy, req.InitialKeys, req.ActorUserID)
		if err != nil {
			return nil, err
		}
		return outcomeToChangeResult(workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
			PolicyVersion:     pol.Version,
			PolicyDigest:      pol.Digest,
		}), nil

	case workloadfed.CommandPreparePolicy:
		iss, pol, err := u.workloadFed.PreparePolicyWithETag(ctx, req.Policy, req.ExpectedETag, req.InitialKeys, req.ActorUserID)
		if err != nil {
			return nil, err
		}
		return outcomeToChangeResult(workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
			PolicyVersion:     pol.Version,
			PolicyDigest:      pol.Digest,
		}), nil

	case workloadfed.CommandRevokeKey:
		iss, rev, err := u.workloadFed.RevokeIssuerKeyWithETag(
			ctx, req.ProviderID, req.AccountID, req.KeyID, req.Reason, req.ExpectedETag, req.ActorUserID, req.RetainPeriod,
		)
		if err != nil {
			return nil, err
		}
		return outcomeToChangeResult(workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
			RevokedKeyID:      rev.KeyID,
		}), nil

	case workloadfed.CommandDisableIssuer:
		iss, err := u.workloadFed.DisableIssuerWithETag(ctx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID)
		if err != nil {
			return nil, err
		}
		return outcomeToChangeResult(workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
		}), nil

	case workloadfed.CommandRetireIssuer:
		iss, err := u.workloadFed.RetireIssuerWithETag(ctx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID)
		if err != nil {
			return nil, err
		}
		return outcomeToChangeResult(workloadfed.ExternalIssuerCommandOutcome{
			ProviderID:        iss.ID,
			State:             iss.State,
			ETag:              iss.ETag,
			ObjectRevision:    iss.ObjectRevision,
			AssertionAudience: iss.AssertionAudience,
		}), nil

	default:
		return nil, fmt.Errorf("%w: unknown external_issuer_change command", workloadfed.ErrInvalidArgument)
	}
}

type externalIssuerCursorScope struct {
	accountID     string
	principalType string
	principalID   string
	sessionID     string
	credentialID  string
	providerID    string
	pageSize      int
}

func externalIssuerCursorScopeFromContext(ctx context.Context, accountID, providerID string, effectivePageSize int) externalIssuerCursorScope {
	p := operations.PrincipalFromContext(ctx)
	sid, _ := callerorigin.SessionIDFrom(ctx)
	cid, _ := callerorigin.CredentialIDFrom(ctx)
	return externalIssuerCursorScope{
		accountID:     accountID,
		principalType: p.Type,
		principalID:   p.ID,
		sessionID:     sid,
		credentialID:  cid,
		providerID:    strings.TrimSpace(providerID),
		pageSize:      effectivePageSize,
	}
}

// encodeExternalIssuerCursor binds the pagination cursor cryptographically to
// (account, caller principal/session/credential, provider filter, page_size, last_id).
// No caller identity, session, or credential appears in clear text in the token.
func (s externalIssuerCursorScope) encode(lastProviderID string) string {
	if lastProviderID == "" {
		return ""
	}
	body := base64.RawURLEncoding.EncodeToString([]byte(lastProviderID))
	view, _ := json.Marshal([]string{
		s.accountID,
		s.principalType,
		s.principalID,
		s.sessionID,
		s.credentialID,
		s.providerID,
		strconv.Itoa(s.pageSize),
		body,
	})
	digest := sha256.Sum256(view)
	return externalIssuerCursorPrefix + base64.RawURLEncoding.EncodeToString(digest[:]) + "." + body
}

func (s externalIssuerCursorScope) decode(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	invalid := shared.InvalidArg("external_issuers_page_token", "external_issuers_page_token is invalid or does not match caller and query")
	if s.providerID != "" || len(raw) > maxExternalIssuerCursorLen {
		return "", invalid
	}
	rest, ok := strings.CutPrefix(raw, externalIssuerCursorPrefix)
	if !ok {
		return "", invalid
	}
	_, body, ok := strings.Cut(rest, ".")
	if !ok || body == "" {
		return "", invalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(decoded) == 0 {
		return "", invalid
	}
	lastID := string(decoded)
	if s.encode(lastID) != raw {
		return "", invalid
	}
	return lastID, nil
}

// filterExternalIssuerBindingsBySAKeyListVisibility narrows active_bindings on
// each issuer strictly to ServiceAccounts where the caller holds SAKey.List
// visibility (iam_service_account#v_list) using a single bounded batch check
// (authzfilter.HeldOn), failing closed on missing or unavailable relation
// checks (ADR-0006, FR-IAM-23).
func (u *GetAccountUseCase) filterExternalIssuerBindingsBySAKeyListVisibility(
	ctx context.Context,
	items []workloadfed.ExternalIssuerDetails,
) error {
	if len(items) == 0 {
		return nil
	}
	uniqueSA := make(map[string]struct{})
	for i := range items {
		for svaID := range items[i].ActiveBindingsBySA {
			if svaID != "" {
				uniqueSA[svaID] = struct{}{}
			}
		}
	}
	if len(uniqueSA) == 0 {
		for i := range items {
			items[i].ActiveBindings = 0
		}
		return nil
	}
	if u.relations == nil {
		return authzguard.AuthzBackendUnavailable()
	}
	subject, ok := authzguard.PrincipalSubject(ctx)
	if !ok {
		for i := range items {
			items[i].ActiveBindings = 0
		}
		return nil
	}
	admin, adminErr := authzguard.SubjectIsClusterAdminPlainE(ctx, u.relations, subject)
	if admin {
		for i := range items {
			var total int64
			for _, cnt := range items[i].ActiveBindingsBySA {
				total += cnt
			}
			items[i].ActiveBindings = total
		}
		return nil
	}
	batchChecker, ok := u.relations.(authzfilter.BatchObjectChecker)
	if !ok {
		return authzguard.AuthzBackendUnavailable()
	}
	objects := make([]string, 0, len(uniqueSA))
	for svaID := range uniqueSA {
		objects = append(objects, "iam_service_account:"+svaID)
	}
	sort.Strings(objects)
	held, err := authzfilter.HeldOn(ctx, batchChecker, subject, "v_list", objects)
	if err != nil {
		return authzguard.AuthzBackendUnavailable()
	}
	if adminErr != nil {
		for _, obj := range objects {
			if !held[obj] {
				return authzguard.AuthzBackendUnavailable()
			}
		}
	}
	for i := range items {
		var visibleCount int64
		for svaID, cnt := range items[i].ActiveBindingsBySA {
			if held["iam_service_account:"+svaID] {
				visibleCount += cnt
			}
		}
		items[i].ActiveBindings = visibleCount
	}
	return nil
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
				MaxJwtLifetimeSeconds:    int32(p.MaxJWTLifetimeSeconds),    // #nosec G115 -- срок политики ограничен допустимым диапазоном секунд
				MaxAccessTokenTtlSeconds: int32(p.MaxAccessTokenTTLSeconds), // #nosec G115 -- срок политики ограничен допустимым диапазоном секунд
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

func (u *UpdateAccountUseCase) checkExternalIssuerFreshness(ctx context.Context, userID string) error {
	if u.freshness == nil {
		return nil
	}
	window := u.freshnessWindow
	if window <= 0 {
		window = 15 * time.Minute
	}
	nowFn := u.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	at, found, err := u.freshness.LastPresentedAt(ctx, domain.UserID(userID))
	if err != nil {
		return status.Error(codes.Unavailable, "freshness check unavailable")
	}
	if !found || nowFn().UTC().Sub(at) > window {
		return workloadfed.ErrSessionNotFresh
	}
	return nil
}

func externalIssuerSessionNotFreshError() error {
	st := status.New(codes.PermissionDenied, "re-authentication required: present a credential again")
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason: "SESSION_NOT_FRESH",
		Domain: refusaldomain.For(refusaldomain.ServiceIAM),
	})
	if err != nil {
		return st.Err()
	}
	return detailed.Err()
}

func mapWorkloadFedErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, workloadfed.ErrSessionNotFresh):
		return externalIssuerSessionNotFreshError()
	case errors.Is(err, workloadfed.ErrAuthorityLost):
		return authzguard.PermissionDenied()
	case errors.Is(err, workloadfed.ErrIdempotencyConflict):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, workloadfed.ErrETagMismatch), errors.Is(err, workloadfed.ErrGenerationConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, workloadfed.ErrPurposeMismatch),
		errors.Is(err, workloadfed.ErrHumanLoginDisabled),
		errors.Is(err, workloadfed.ErrLegacyFieldLoss),
		errors.Is(err, workloadfed.ErrRetirePrecondition),
		errors.Is(err, workloadfed.ErrChainInactive),
		errors.Is(err, workloadfed.ErrKeyMaterialRevoked),
		errors.Is(err, workloadfed.ErrKeyMaterialConflict):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, workloadfed.ErrUnknownProvider), errors.Is(err, workloadfed.ErrUnknownKey):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, workloadfed.ErrInvalidArgument),
		errors.Is(err, workloadfed.ErrAccountMismatch),
		errors.Is(err, workloadfed.ErrTransportTrustInvalid),
		errors.Is(err, workloadfed.ErrTransportTrustOriginDenied):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		if _, ok := status.FromError(err); ok {
			return err
		}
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
