// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package identity_provider

import (
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func protoPurposeToDomain(p iamv1.IdentityProvider_Purpose) (workloadfed.Purpose, error) {
	switch p {
	case iamv1.IdentityProvider_WORKLOAD:
		return workloadfed.PurposeWorkload, nil
	case iamv1.IdentityProvider_HUMAN_LOGIN:
		return workloadfed.PurposeHumanLogin, nil
	default:
		return "", fmt.Errorf("%w: purpose must be WORKLOAD or HUMAN_LOGIN", workloadfed.ErrInvalidArgument)
	}
}

func domainPurposeToProto(p workloadfed.Purpose) iamv1.IdentityProvider_Purpose {
	switch p {
	case workloadfed.PurposeWorkload:
		return iamv1.IdentityProvider_WORKLOAD
	case workloadfed.PurposeHumanLogin:
		return iamv1.IdentityProvider_HUMAN_LOGIN
	default:
		return iamv1.IdentityProvider_PURPOSE_UNSPECIFIED
	}
}

func domainStateToProto(s workloadfed.IssuerState) iamv1.IdentityProvider_State {
	switch s {
	case workloadfed.IssuerStatePendingKeys:
		return iamv1.IdentityProvider_PENDING_KEYS
	case workloadfed.IssuerStateActive:
		return iamv1.IdentityProvider_ACTIVE
	case workloadfed.IssuerStateDraft:
		return iamv1.IdentityProvider_DRAFT
	case workloadfed.IssuerStateEnabled:
		return iamv1.IdentityProvider_ENABLED
	case workloadfed.IssuerStateDisabled:
		return iamv1.IdentityProvider_DISABLED
	case workloadfed.IssuerStateRetired:
		return iamv1.IdentityProvider_RETIRED
	default:
		return iamv1.IdentityProvider_STATE_UNSPECIFIED
	}
}

func domainReadinessToProto(r workloadfed.Readiness) iamv1.IdentityProvider_Readiness {
	switch r {
	case workloadfed.ReadinessReady:
		return iamv1.IdentityProvider_READY
	case workloadfed.ReadinessDegraded:
		return iamv1.IdentityProvider_DEGRADED
	case workloadfed.ReadinessFailed:
		return iamv1.IdentityProvider_FAILED
	default:
		return iamv1.IdentityProvider_NOT_READY
	}
}

func protoTransportTrustToDomain(pb *iamv1.TransportTrust) (workloadfed.TransportTrust, error) {
	if pb == nil || len(pb.GetOrigins()) == 0 {
		return workloadfed.TransportTrust{}, nil
	}
	origins := make([]workloadfed.TransportTrustOrigin, 0, len(pb.GetOrigins()))
	for _, o := range pb.GetOrigins() {
		if o == nil {
			return workloadfed.TransportTrust{}, fmt.Errorf("%w: nil origin entry", workloadfed.ErrTransportTrustInvalid)
		}
		var mode workloadfed.TransportTrustMode
		switch o.GetMode() {
		case iamv1.TransportTrustOrigin_SYSTEM:
			mode = workloadfed.TransportTrustSystem
		case iamv1.TransportTrustOrigin_CUSTOM_CA:
			mode = workloadfed.TransportTrustCustomCA
		default:
			return workloadfed.TransportTrust{}, fmt.Errorf("%w: transportTrust origin mode must be SYSTEM or CUSTOM_CA", workloadfed.ErrTransportTrustInvalid)
		}
		origins = append(origins, workloadfed.TransportTrustOrigin{
			Origin:            o.GetOrigin(),
			Mode:              mode,
			CACertificatesPEM: append([]string(nil), o.GetCaCertificatesPem()...),
		})
	}
	return workloadfed.TransportTrust{Origins: origins}, nil
}

func domainTransportTrustToView(t workloadfed.TransportTrust) *iamv1.TransportTrustView {
	if len(t.Origins) == 0 {
		return nil
	}
	out := &iamv1.TransportTrustView{
		Origins: make([]*iamv1.TransportTrustOriginView, 0, len(t.Origins)),
	}
	for _, o := range t.Origins {
		var mode iamv1.TransportTrustOrigin_Mode
		switch o.Mode {
		case workloadfed.TransportTrustSystem:
			mode = iamv1.TransportTrustOrigin_SYSTEM
		case workloadfed.TransportTrustCustomCA:
			mode = iamv1.TransportTrustOrigin_CUSTOM_CA
		}
		out.Origins = append(out.Origins, &iamv1.TransportTrustOriginView{
			Origin:                         o.Origin,
			Mode:                           mode,
			CaCertificateThumbprintsSha256: append([]string(nil), o.CACertificateThumbprintsSHA256...),
		})
	}
	return out
}

func protoPinnedKeysToDomain(in []*iamv1.IdentityProviderPublicKeyInput) ([]workloadfed.IssuerKey, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]workloadfed.IssuerKey, 0, len(in))
	for _, k := range in {
		if k == nil || strings.TrimSpace(k.GetKid()) == "" || strings.TrimSpace(k.GetAlgorithm()) == "" || strings.TrimSpace(k.GetPublicKeyPem()) == "" {
			return nil, fmt.Errorf("%w: pinned_keys entry requires kid, algorithm, and public_key_pem", workloadfed.ErrInvalidArgument)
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

func protoOidcToDomain(pb *iamv1.OidcIdentityProviderConfig) *workloadfed.OidcConfig {
	if pb == nil {
		return nil
	}
	return &workloadfed.OidcConfig{
		Issuer:          pb.GetIssuer(),
		ClientID:        pb.GetClientId(),
		ClientSecretRef: pb.GetClientSecretRef(),
		Scopes:          append([]string(nil), pb.GetScopes()...),
		DiscoveryURL:    pb.GetDiscoveryUrl(),
	}
}

func protoSamlToDomain(pb *iamv1.SamlIdentityProviderConfig) *workloadfed.SamlConfig {
	if pb == nil {
		return nil
	}
	return &workloadfed.SamlConfig{
		EntityID:     pb.GetEntityId(),
		MetadataRef:  pb.GetMetadataRef(),
		MetadataURL:  pb.GetMetadataUrl(),
		NameIDFormat: pb.GetNameIdFormat(),
	}
}

func checkOutcomeToProto(c workloadfed.CheckOutcome) *iamv1.IdentityProviderCheckOutcome {
	return &iamv1.IdentityProviderCheckOutcome{
		Status:                      c.Status,
		Code:                        c.Code,
		Message:                     c.Message,
		Origin:                      c.Origin,
		VerifiedCaThumbprintsSha256: append([]string(nil), c.VerifiedCAThumbprintsSHA256...),
		KeyCount:                    int32(c.KeyCount), // #nosec G115 -- число ключей ограничено MaxKeysPerSnapshot (32)
	}
}

func testSummaryToProto(ts *workloadfed.TestSummary) *iamv1.IdentityProviderTestSummary {
	if ts == nil {
		return nil
	}
	return &iamv1.IdentityProviderTestSummary{
		Kind:           ts.Kind,
		Passed:         ts.Passed,
		TestedAt:       timestamppb.New(ts.TestedAt.UTC()),
		TestedRevision: ts.TestedRevision,
		TlsCheck:       checkOutcomeToProto(ts.TLSCheck),
		MetadataCheck:  checkOutcomeToProto(ts.MetadataCheck),
		KeysCheck:      checkOutcomeToProto(ts.KeysCheck),
		EndToEndCheck:  checkOutcomeToProto(ts.EndToEndCheck),
	}
}

func policyReadiness(iss workloadfed.ExternalIssuer, p workloadfed.IssuerPolicy, snap workloadfed.PolicySnapshotMeta, now time.Time) workloadfed.Readiness {
	if iss.State == workloadfed.IssuerStateDisabled || iss.State == workloadfed.IssuerStateRetired {
		return workloadfed.ReadinessNotReady
	}
	if iss.NotAfter != nil && !now.Before(*iss.NotAfter) {
		return workloadfed.ReadinessNotReady
	}
	if p.NotAfter != nil && !now.Before(*p.NotAfter) {
		return workloadfed.ReadinessNotReady
	}
	if p.ActiveGeneration < 1 {
		return workloadfed.ReadinessNotReady
	}
	if snap.StaleAfter != nil && !now.Before(*snap.StaleAfter) {
		return workloadfed.ReadinessDegraded
	}
	return workloadfed.ReadinessReady
}

func providerReadiness(det workloadfed.ExternalIssuerDetails, now time.Time) workloadfed.Readiness {
	iss := det.Issuer
	switch iss.Purpose {
	case workloadfed.PurposeWorkload:
		if iss.State == workloadfed.IssuerStateDisabled || iss.State == workloadfed.IssuerStateRetired || iss.State == workloadfed.IssuerStatePendingKeys {
			return workloadfed.ReadinessNotReady
		}
		for _, p := range det.Policies {
			if policyReadiness(iss, p, det.SnapshotsByVersion[p.Version], now) == workloadfed.ReadinessReady {
				return workloadfed.ReadinessReady
			}
		}
		return workloadfed.ReadinessNotReady
	case workloadfed.PurposeHumanLogin:
		if iss.State == workloadfed.IssuerStateDisabled || iss.State == workloadfed.IssuerStateRetired {
			return workloadfed.ReadinessNotReady
		}
		if iss.LastTestResult != nil && iss.LastTestResult.TestedRevision == iss.ConfigRevision {
			if iss.LastTestResult.Passed {
				return workloadfed.ReadinessReady
			}
			return workloadfed.ReadinessFailed
		}
		return workloadfed.ReadinessNotReady
	default:
		return workloadfed.ReadinessNotReady
	}
}

func detailsToProto(det workloadfed.ExternalIssuerDetails, now time.Time, publicBaseURL string) *iamv1.IdentityProvider {
	iss := det.Issuer
	pb := &iamv1.IdentityProvider{
		Id:             iss.ID,
		AccountId:      iss.AccountID,
		Name:           iss.Name,
		Purpose:        domainPurposeToProto(iss.Purpose),
		State:          domainStateToProto(iss.State),
		Readiness:      domainReadinessToProto(providerReadiness(det, now)),
		Etag:           iss.ETag,
		ObjectRevision: iss.ObjectRevision,
		ConfigRevision: iss.ConfigRevision,
		TrustEpoch:     iss.TrustEpoch,
		NotAfter:       timePtrToProto(iss.NotAfter),
		DisabledAt:     timePtrToProto(iss.DisabledAt),
		RetiredAt:      timePtrToProto(iss.RetiredAt),
		CreatedAt:      timestamppb.New(iss.CreatedAt.UTC()),
		UpdatedAt:      timestamppb.New(iss.UpdatedAt.UTC()),
		TransportTrust: domainTransportTrustToView(iss.TransportTrust),
		LastTest:       testSummaryToProto(iss.LastTestResult),
	}

	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		base = "https://iam.kaname.internal"
	}

	switch iss.Purpose {
	case workloadfed.PurposeWorkload:
		var latestTrustMode string
		policies := make([]*iamv1.WorkloadIdentityProviderPolicy, 0, len(det.Policies))
		for _, p := range det.Policies {
			latestTrustMode = string(p.TrustMode)
			snap := det.SnapshotsByVersion[p.Version]
			policies = append(policies, &iamv1.WorkloadIdentityProviderPolicy{
				Version:                  p.Version,
				Digest:                   p.Digest,
				TrustMode:                string(p.TrustMode),
				AllowedAlgorithms:        append([]string(nil), p.AllowedAlgorithms...),
				MaxJwtLifetimeSeconds:    int32(p.MaxJWTLifetimeSeconds),    // #nosec G115 -- срок политики ограничен допустимым диапазоном секунд
				MaxAccessTokenTtlSeconds: int32(p.MaxAccessTokenTTLSeconds), // #nosec G115 -- срок политики ограничен допустимым диапазоном секунд
				NotAfter:                 timePtrToProto(p.NotAfter),
				KeysetGeneration:         p.ActiveGeneration,
				Readiness:                domainReadinessToProto(policyReadiness(iss, p, snap, now)),
				ConfirmedAt:              timePtrToProto(snap.ConfirmedAt),
				StaleAfter:               timePtrToProto(snap.StaleAfter),
				KeyCount:                 int32(snap.KeyCount), // #nosec G115 -- число ключей ограничено MaxKeysPerSnapshot (32)
				TransportTrust:           domainTransportTrustToView(p.TransportTrust),
				CreatedAt:                timestamppb.New(p.CreatedAt.UTC()),
			})
		}
		pb.Config = &iamv1.IdentityProvider_Workload{
			Workload: &iamv1.WorkloadIdentityProviderView{
				Issuer:                iss.Issuer,
				Profile:               string(iss.Profile),
				TrustMode:             latestTrustMode,
				AssertionAudience:     iss.AssertionAudience,
				VerificationProfileId: iss.VerificationProfileID,
				ActiveBindingsCount:   det.ActiveBindings,
				Policies:              policies,
			},
		}
	case workloadfed.PurposeHumanLogin:
		if iss.HumanProtocol == workloadfed.HumanProtocolOIDC && iss.OIDCConfig != nil {
			pb.Config = &iamv1.IdentityProvider_Oidc{
				Oidc: &iamv1.OidcIdentityProviderView{
					Issuer:          iss.OIDCConfig.Issuer,
					ClientId:        iss.OIDCConfig.ClientID,
					ClientSecretRef: iss.OIDCConfig.ClientSecretRef,
					Scopes:          append([]string(nil), iss.OIDCConfig.Scopes...),
					DiscoveryUrl:    iss.OIDCConfig.DiscoveryURL,
					RedirectUri:     base + "/iam/v1/auth/federation/oidc/" + iss.ID + "/callback",
				},
			}
		} else if iss.HumanProtocol == workloadfed.HumanProtocolSAML && iss.SAMLConfig != nil {
			pb.Config = &iamv1.IdentityProvider_Saml{
				Saml: &iamv1.SamlIdentityProviderView{
					EntityId:     iss.SAMLConfig.EntityID,
					MetadataRef:  iss.SAMLConfig.MetadataRef,
					MetadataUrl:  iss.SAMLConfig.MetadataURL,
					NameIdFormat: iss.SAMLConfig.NameIDFormat,
					AcsUrl:       base + "/iam/v1/auth/federation/saml/" + iss.ID + "/acs",
					SpEntityId:   base + "/iam/v1/auth/federation/saml/" + iss.ID + "/metadata",
				},
			}
		}
	}
	return pb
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
