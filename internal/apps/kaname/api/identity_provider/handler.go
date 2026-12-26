// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package identity_provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Create registers a new account-scoped IdentityProvider with mandatory
// immutable purpose (WORKLOAD or HUMAN_LOGIN) and exactly one matching config branch.
func (h *Handler) Create(ctx context.Context, req *iamv1.CreateIdentityProviderRequest) (*operationpb.Operation, error) {
	accountID := strings.TrimSpace(req.GetAccountId())
	name := strings.TrimSpace(req.GetName())
	purpose, err := protoPurposeToDomain(req.GetPurpose())
	if err != nil {
		return nil, mapErr(err)
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	trust, err := protoTransportTrustToDomain(req.GetTransportTrust())
	if err != nil {
		return nil, mapErr(err)
	}
	notAfter := protoTimestampPtr(req.GetNotAfter())
	if name == "" {
		return nil, shared.InvalidArg("name", "name is required")
	}

	// Read all oneof config branches explicitly so request_field_has_a_reader verifies every field.
	workloadCfg := req.GetWorkload()
	oidcCfg := req.GetOidc()
	samlCfg := req.GetSaml()
	_ = req.GetConfig()

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:      workloadfed.CommandCreateIssuer,
		AccountID: accountID,
	}

	switch purpose {
	case workloadfed.PurposeWorkload:
		if workloadCfg == nil || oidcCfg != nil || samlCfg != nil {
			return nil, shared.InvalidArg("workload", "purpose WORKLOAD requires workload config exclusively")
		}
		actor, txAuth, txFresh, aerr := h.authorizeWorkloadWrite(ctx, accountID)
		if aerr != nil {
			return nil, aerr
		}
		issuerURL := strings.TrimSpace(workloadCfg.GetIssuer())
		prof := workloadfed.Profile(strings.TrimSpace(workloadCfg.GetProfile()))
		mode := workloadfed.TrustMode(strings.TrimSpace(workloadCfg.GetTrustMode()))
		if issuerURL == "" || !prof.Valid() || !mode.Valid() {
			return nil, shared.InvalidArg("workload", "workload requires valid issuer, profile, and trust_mode")
		}
		pinnedKeys, kerr := protoPinnedKeysToDomain(workloadCfg.GetPinnedKeys())
		if kerr != nil {
			return nil, mapErr(kerr)
		}
		if mode == workloadfed.TrustModePinned && len(pinnedKeys) == 0 {
			return nil, shared.InvalidArg("workload.pinned_keys", "PINNED trust_mode requires pinned_keys")
		}
		polNotAfter := protoTimestampPtr(workloadCfg.GetNotAfter())
		if polNotAfter == nil {
			polNotAfter = notAfter
		}
		if notAfter == nil {
			notAfter = polNotAfter
		}
		verProfID := strings.TrimSpace(workloadCfg.GetVerificationProfileId())
		cmdReq.ActorUserID = actor
		cmdReq.RequireOwnerOrSuperAdmin = true
		cmdReq.VerifyAuthorityInTx = txAuth
		cmdReq.VerifyFreshnessInTx = txFresh
		cmdReq.Issuer = workloadfed.ExternalIssuer{
			AccountID:             accountID,
			Name:                  name,
			Purpose:               workloadfed.PurposeWorkload,
			Issuer:                issuerURL,
			Profile:               prof,
			TransportTrust:        trust,
			VerificationProfileID: verProfID,
			NotAfter:              notAfter,
		}
		cmdReq.Policy = workloadfed.IssuerPolicy{
			AccountID:                accountID,
			Version:                  1,
			TrustMode:                mode,
			SourceConfig:             stringMapToAny(workloadCfg.GetSourceConfig()),
			TransportTrust:           trust,
			VerificationProfileID:    verProfID,
			AllowedAlgorithms:        append([]string(nil), workloadCfg.GetAllowedAlgorithms()...),
			MaxJWTLifetimeSeconds:    int(workloadCfg.GetMaxJwtLifetimeSeconds()),
			MaxAccessTokenTTLSeconds: int(workloadCfg.GetMaxAccessTokenTtlSeconds()),
			NotAfter:                 polNotAfter,
		}
		cmdReq.InitialKeys = pinnedKeys

	case workloadfed.PurposeHumanLogin:
		if workloadCfg != nil || (oidcCfg == nil && samlCfg == nil) || (oidcCfg != nil && samlCfg != nil) {
			return nil, shared.InvalidArg("config", "purpose HUMAN_LOGIN requires exactly one of oidc or saml config")
		}
		actor, txFresh, aerr := h.authorizeHumanLoginWrite(ctx, accountID)
		if aerr != nil {
			return nil, aerr
		}
		cmdReq.ActorUserID = actor
		cmdReq.RequireOwnerOnly = true
		cmdReq.VerifyFreshnessInTx = txFresh
		iss := workloadfed.ExternalIssuer{
			AccountID:      accountID,
			Name:           name,
			Purpose:        workloadfed.PurposeHumanLogin,
			TransportTrust: trust,
			NotAfter:       notAfter,
		}
		if oidcCfg != nil {
			iss.HumanProtocol = workloadfed.HumanProtocolOIDC
			iss.OIDCConfig = protoOidcToDomain(oidcCfg)
		} else {
			iss.HumanProtocol = workloadfed.HumanProtocolSAML
			iss.SAMLConfig = protoSamlToDomain(samlCfg)
		}
		cmdReq.Issuer = iss
	}

	clone, _ := proto.Clone(req).(*iamv1.CreateIdentityProviderRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("create", accountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Create identity provider %s", name), purpose)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// List returns paginated IdentityProviders in one account with optional purpose filter
// and a cryptographically bound pagination cursor.
func (h *Handler) List(ctx context.Context, req *iamv1.ListIdentityProvidersRequest) (*iamv1.ListIdentityProvidersResponse, error) {
	accountID := strings.TrimSpace(req.GetAccountId())
	if err := h.requireAccountGetAuthority(ctx, accountID); err != nil {
		return nil, err
	}
	var purposeFilter workloadfed.Purpose
	if req.GetPurpose() != iamv1.IdentityProvider_PURPOSE_UNSPECIFIED {
		p, err := protoPurposeToDomain(req.GetPurpose())
		if err != nil {
			return nil, mapErr(err)
		}
		purposeFilter = p
	}
	pageSize := int(req.GetPageSize())
	if pageSize < 0 || pageSize > 200 {
		return nil, shared.InvalidArg("page_size", "page_size must be between 0 and 200")
	}
	effectivePageSize := pageSize
	if effectivePageSize == 0 {
		effectivePageSize = 50
	}
	scope := cursorScopeFromContext(ctx, accountID, purposeFilter, effectivePageSize)
	afterID, err := scope.decode(req.GetPageToken())
	if err != nil {
		return nil, err
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	items, rawNext, err := h.store.ListIdentityProviders(ctx, accountID, purposeFilter, effectivePageSize, afterID)
	if err != nil {
		return nil, mapErr(err)
	}
	if err := h.filterBindingsBySAKeyListVisibility(ctx, items); err != nil {
		return nil, err
	}
	now := h.now().UTC()
	out := &iamv1.ListIdentityProvidersResponse{
		IdentityProviders: make([]*iamv1.IdentityProvider, 0, len(items)),
		NextPageToken:     scope.encode(rawNext),
	}
	for _, det := range items {
		out.IdentityProviders = append(out.IdentityProviders, detailsToProto(det, now, h.publicBaseURL))
	}
	return out, nil
}

// Get returns a single IdentityProvider by ID without exposing secrets.
func (h *Handler) Get(ctx context.Context, req *iamv1.GetIdentityProviderRequest) (*iamv1.IdentityProvider, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	if providerID == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id is required")
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}
	if err := h.requireAccountGetAuthority(ctx, det.Issuer.AccountID); err != nil {
		return nil, err
	}
	if err := h.filterBindingsBySAKeyListVisibility(ctx, []workloadfed.ExternalIssuerDetails{det}); err != nil {
		return nil, err
	}
	return detailsToProto(det, h.now().UTC(), h.publicBaseURL), nil
}

// Test performs an isolated TLS / metadata / keys / readiness diagnostic probe
// without creating sessions or mutating policy state.
func (h *Handler) Test(ctx context.Context, req *iamv1.TestIdentityProviderRequest) (*iamv1.TestIdentityProviderResponse, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	policyVersion := req.GetPolicyVersion()
	if providerID == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id is required")
	}
	if policyVersion < 0 {
		return nil, shared.InvalidArg("policy_version", "policy_version must be non-negative")
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}
	var actor string
	if det.Issuer.Purpose == workloadfed.PurposeHumanLogin {
		actor, _, err = h.authorizeHumanLoginWrite(ctx, det.Issuer.AccountID)
	} else {
		actor, _, _, err = h.authorizeWorkloadWrite(ctx, det.Issuer.AccountID)
	}
	if err != nil {
		return nil, err
	}

	summary := h.runProviderTest(ctx, det, policyVersion)
	if serr := h.store.SaveProviderTestResult(ctx, det.Issuer.ID, det.Issuer.AccountID, actor, summary); serr != nil {
		return nil, mapErr(serr)
	}
	det.Issuer.LastTestResult = &summary
	return &iamv1.TestIdentityProviderResponse{
		ProviderId:     det.Issuer.ID,
		Purpose:        domainPurposeToProto(det.Issuer.Purpose),
		State:          domainStateToProto(det.Issuer.State),
		Readiness:      domainReadinessToProto(providerReadiness(det, summary.TestedAt)),
		TestedRevision: summary.TestedRevision,
		TestedAt:       timestamppb.New(summary.TestedAt.UTC()),
		Passed:         summary.Passed,
		TlsCheck:       checkOutcomeToProto(summary.TLSCheck),
		MetadataCheck:  checkOutcomeToProto(summary.MetadataCheck),
		KeysCheck:      checkOutcomeToProto(summary.KeysCheck),
		EndToEndCheck:  checkOutcomeToProto(summary.EndToEndCheck),
	}, nil
}

// PreparePolicy creates a new immutable WORKLOAD policy version under ETag CAS.
func (h *Handler) PreparePolicy(ctx context.Context, req *iamv1.PrepareIdentityProviderPolicyRequest) (*operationpb.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	expectedETag := strings.TrimSpace(req.GetExpectedEtag())
	if providerID == "" || expectedETag == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id and expected_etag are required")
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	mode := workloadfed.TrustMode(strings.TrimSpace(req.GetTrustMode()))
	if !mode.Valid() {
		return nil, shared.InvalidArg("trust_mode", "invalid trust_mode")
	}
	trust, err := protoTransportTrustToDomain(req.GetTransportTrust())
	if err != nil {
		return nil, mapErr(err)
	}
	pinnedKeys, err := protoPinnedKeysToDomain(req.GetPinnedKeys())
	if err != nil {
		return nil, mapErr(err)
	}
	if mode == workloadfed.TrustModePinned && len(pinnedKeys) == 0 {
		return nil, shared.InvalidArg("pinned_keys", "PINNED trust_mode requires pinned_keys")
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}
	actor, txAuth, txFresh, err := h.authorizeWorkloadWrite(ctx, det.Issuer.AccountID)
	if err != nil {
		return nil, err
	}
	if det.Issuer.Purpose != workloadfed.PurposeWorkload {
		return nil, mapErr(workloadfed.ErrPurposeMismatch)
	}

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:                     workloadfed.CommandPreparePolicy,
		AccountID:                det.Issuer.AccountID,
		ActorUserID:              actor,
		ProviderID:               providerID,
		ExpectedETag:             expectedETag,
		RequireOwnerOrSuperAdmin: true,
		VerifyAuthorityInTx:      txAuth,
		VerifyFreshnessInTx:      txFresh,
		Policy: workloadfed.IssuerPolicy{
			ProviderID:               providerID,
			AccountID:                det.Issuer.AccountID,
			TrustMode:                mode,
			SourceConfig:             stringMapToAny(req.GetSourceConfig()),
			TransportTrust:           trust,
			VerificationProfileID:    strings.TrimSpace(req.GetVerificationProfileId()),
			AllowedAlgorithms:        append([]string(nil), req.GetAllowedAlgorithms()...),
			MaxJWTLifetimeSeconds:    int(req.GetMaxJwtLifetimeSeconds()),
			MaxAccessTokenTTLSeconds: int(req.GetMaxAccessTokenTtlSeconds()),
			NotAfter:                 protoTimestampPtr(req.GetNotAfter()),
		},
		InitialKeys: pinnedKeys,
	}

	clone, _ := proto.Clone(req).(*iamv1.PrepareIdentityProviderPolicyRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("prepare_policy", det.Issuer.AccountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Prepare policy for %s", providerID), workloadfed.PurposeWorkload)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// RevokeKey records an emergency key ban across all generations of a WORKLOAD provider.
func (h *Handler) RevokeKey(ctx context.Context, req *iamv1.RevokeIdentityProviderKeyRequest) (*operationpb.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	expectedETag := strings.TrimSpace(req.GetExpectedEtag())
	keyID := strings.TrimSpace(req.GetKeyId())
	reason := strings.TrimSpace(req.GetReason())
	if providerID == "" || expectedETag == "" || keyID == "" {
		return nil, shared.InvalidArg("key_id", "provider_id, expected_etag, and key_id are required")
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}
	actor, txAuth, txFresh, err := h.authorizeWorkloadWrite(ctx, det.Issuer.AccountID)
	if err != nil {
		return nil, err
	}
	if det.Issuer.Purpose != workloadfed.PurposeWorkload {
		return nil, mapErr(workloadfed.ErrPurposeMismatch)
	}

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:                     workloadfed.CommandRevokeKey,
		AccountID:                det.Issuer.AccountID,
		ActorUserID:              actor,
		ProviderID:               providerID,
		ExpectedETag:             expectedETag,
		KeyID:                    keyID,
		Reason:                   reason,
		RetainPeriod:             24 * time.Hour,
		RequireOwnerOrSuperAdmin: true,
		VerifyAuthorityInTx:      txAuth,
		VerifyFreshnessInTx:      txFresh,
	}

	clone, _ := proto.Clone(req).(*iamv1.RevokeIdentityProviderKeyRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("revoke_key", det.Issuer.AccountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Revoke key %s on %s", keyID, providerID), workloadfed.PurposeWorkload)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// UpdateConfig creates a new testable config_revision for a HUMAN_LOGIN provider.
func (h *Handler) UpdateConfig(ctx context.Context, req *iamv1.UpdateIdentityProviderConfigRequest) (*operationpb.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	expectedETag := strings.TrimSpace(req.GetExpectedEtag())
	if providerID == "" || expectedETag == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id and expected_etag are required")
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	trust, err := protoTransportTrustToDomain(req.GetTransportTrust())
	if err != nil {
		return nil, mapErr(err)
	}
	oidcCfg := req.GetOidc()
	samlCfg := req.GetSaml()
	_ = req.GetConfig()
	if (oidcCfg == nil && samlCfg == nil) || (oidcCfg != nil && samlCfg != nil) {
		return nil, shared.InvalidArg("config", "updateConfig requires exactly one of oidc or saml config")
	}
	notAfter := protoTimestampPtr(req.GetNotAfter())
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}
	actor, txFresh, err := h.authorizeHumanLoginWrite(ctx, det.Issuer.AccountID)
	if err != nil {
		return nil, err
	}
	if det.Issuer.Purpose != workloadfed.PurposeHumanLogin {
		return nil, mapErr(workloadfed.ErrPurposeMismatch)
	}

	iss := workloadfed.ExternalIssuer{
		ID:             providerID,
		AccountID:      det.Issuer.AccountID,
		Purpose:        workloadfed.PurposeHumanLogin,
		TransportTrust: trust,
		NotAfter:       notAfter,
	}
	if oidcCfg != nil {
		iss.HumanProtocol = workloadfed.HumanProtocolOIDC
		iss.OIDCConfig = protoOidcToDomain(oidcCfg)
	} else {
		iss.HumanProtocol = workloadfed.HumanProtocolSAML
		iss.SAMLConfig = protoSamlToDomain(samlCfg)
	}

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:                workloadfed.CommandUpdateConfig,
		AccountID:           det.Issuer.AccountID,
		ActorUserID:         actor,
		ProviderID:          providerID,
		ExpectedETag:        expectedETag,
		RequireOwnerOnly:    true,
		VerifyFreshnessInTx: txFresh,
		Issuer:              iss,
	}

	clone, _ := proto.Clone(req).(*iamv1.UpdateIdentityProviderConfigRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("update_config", det.Issuer.AccountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Update config for %s", providerID), workloadfed.PurposeHumanLogin)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Enable activates a tested HUMAN_LOGIN provider when the kaname#1194 runtime is enabled.
func (h *Handler) Enable(ctx context.Context, req *iamv1.EnableIdentityProviderRequest) (*operationpb.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	expectedETag := strings.TrimSpace(req.GetExpectedEtag())
	if providerID == "" || expectedETag == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id and expected_etag are required")
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}
	actor, txFresh, err := h.authorizeHumanLoginWrite(ctx, det.Issuer.AccountID)
	if err != nil {
		return nil, err
	}
	if det.Issuer.Purpose != workloadfed.PurposeHumanLogin {
		return nil, mapErr(workloadfed.ErrPurposeMismatch)
	}

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:                     workloadfed.CommandEnableIssuer,
		AccountID:                det.Issuer.AccountID,
		ActorUserID:              actor,
		ProviderID:               providerID,
		ExpectedETag:             expectedETag,
		RequireOwnerOnly:         true,
		VerifyFreshnessInTx:      txFresh,
		HumanLoginRuntimeEnabled: h.humanLoginRuntimeEnabled,
	}

	clone, _ := proto.Clone(req).(*iamv1.EnableIdentityProviderRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("enable", det.Issuer.AccountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Enable identity provider %s", providerID), workloadfed.PurposeHumanLogin)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Disable suspends an IdentityProvider across all its policies / login paths under ETag CAS.
func (h *Handler) Disable(ctx context.Context, req *iamv1.DisableIdentityProviderRequest) (*operationpb.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	expectedETag := strings.TrimSpace(req.GetExpectedEtag())
	if providerID == "" || expectedETag == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id and expected_etag are required")
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:         workloadfed.CommandDisableIssuer,
		AccountID:    det.Issuer.AccountID,
		ProviderID:   providerID,
		ExpectedETag: expectedETag,
	}
	if det.Issuer.Purpose == workloadfed.PurposeHumanLogin {
		actor, txFresh, aerr := h.authorizeHumanLoginWrite(ctx, det.Issuer.AccountID)
		if aerr != nil {
			return nil, aerr
		}
		cmdReq.ActorUserID = actor
		cmdReq.RequireOwnerOnly = true
		cmdReq.VerifyFreshnessInTx = txFresh
	} else {
		actor, txAuth, txFresh, aerr := h.authorizeWorkloadWrite(ctx, det.Issuer.AccountID)
		if aerr != nil {
			return nil, aerr
		}
		cmdReq.ActorUserID = actor
		cmdReq.RequireOwnerOrSuperAdmin = true
		cmdReq.VerifyAuthorityInTx = txAuth
		cmdReq.VerifyFreshnessInTx = txFresh
	}

	clone, _ := proto.Clone(req).(*iamv1.DisableIdentityProviderRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("disable", det.Issuer.AccountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Disable identity provider %s", providerID), det.Issuer.Purpose)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}

// Retire permanently retires a disabled IdentityProvider once dependencies are cleared.
func (h *Handler) Retire(ctx context.Context, req *iamv1.RetireIdentityProviderRequest) (*operationpb.Operation, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	providerID := strings.TrimSpace(req.GetProviderId())
	expectedETag := strings.TrimSpace(req.GetExpectedEtag())
	if providerID == "" || expectedETag == "" {
		return nil, shared.InvalidArg("provider_id", "provider_id and expected_etag are required")
	}
	idempotencyKey, err := resolveIdempotencyKey(ctx, req.GetIdempotencyKey())
	if err != nil {
		return nil, err
	}
	if h.store == nil {
		return nil, status.Error(codes.Unavailable, "identity provider store unavailable")
	}
	det, err := h.store.GetIdentityProviderByID(ctx, providerID)
	if err != nil {
		if status.Code(mapErr(err)) == codes.NotFound {
			return nil, authzguard.PermissionDenied()
		}
		return nil, mapErr(err)
	}

	cmdReq := workloadfed.ExternalIssuerCommandRequest{
		Kind:         workloadfed.CommandRetireIssuer,
		AccountID:    det.Issuer.AccountID,
		ProviderID:   providerID,
		ExpectedETag: expectedETag,
	}
	if det.Issuer.Purpose == workloadfed.PurposeHumanLogin {
		actor, txFresh, aerr := h.authorizeHumanLoginWrite(ctx, det.Issuer.AccountID)
		if aerr != nil {
			return nil, aerr
		}
		cmdReq.ActorUserID = actor
		cmdReq.RequireOwnerOnly = true
		cmdReq.VerifyFreshnessInTx = txFresh
	} else {
		actor, txAuth, txFresh, aerr := h.authorizeWorkloadWrite(ctx, det.Issuer.AccountID)
		if aerr != nil {
			return nil, aerr
		}
		cmdReq.ActorUserID = actor
		cmdReq.RequireOwnerOrSuperAdmin = true
		cmdReq.VerifyAuthorityInTx = txAuth
		cmdReq.VerifyFreshnessInTx = txFresh
	}

	clone, _ := proto.Clone(req).(*iamv1.RetireIdentityProviderRequest)
	clone.IdempotencyKey = ""
	digest, derr := computeRequestDigest("retire", det.Issuer.AccountID, clone)
	if derr != nil {
		return nil, status.Error(codes.Internal, "internal error")
	}

	op, err := h.executeCommand(ctx, cmdReq, idempotencyKey, digest, fmt.Sprintf("Retire identity provider %s", providerID), det.Issuer.Purpose)
	if err != nil {
		return nil, err
	}
	return shared.OperationToProto(op), nil
}
