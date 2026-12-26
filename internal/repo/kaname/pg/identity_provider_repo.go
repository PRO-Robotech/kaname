// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func unmarshalOidcConfigJSON(raw []byte) *workloadfed.OidcConfig {
	if len(raw) == 0 || string(raw) == "{}" {
		return nil
	}
	var cfg workloadfed.OidcConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.Issuer == "" {
		return nil
	}
	return &cfg
}

func unmarshalSamlConfigJSON(raw []byte) *workloadfed.SamlConfig {
	if len(raw) == 0 || string(raw) == "{}" {
		return nil
	}
	var cfg workloadfed.SamlConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.EntityID == "" {
		return nil
	}
	return &cfg
}

func unmarshalTestSummaryJSON(raw []byte) *workloadfed.TestSummary {
	if len(raw) == 0 {
		return nil
	}
	var ts workloadfed.TestSummary
	if err := json.Unmarshal(raw, &ts); err != nil || ts.Kind == "" {
		return nil
	}
	return &ts
}

func validateHumanLoginConfig(
	protocol workloadfed.HumanProtocol,
	oidc *workloadfed.OidcConfig,
	saml *workloadfed.SamlConfig,
	rawTrust workloadfed.TransportTrust,
) (issuerVal string, normTrust workloadfed.TransportTrust, oidcJSON, samlJSON []byte, err error) {
	switch protocol {
	case workloadfed.HumanProtocolOIDC:
		if oidc == nil || saml != nil {
			return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: OIDC HUMAN_LOGIN requires oidc config exclusively", workloadfed.ErrInvalidArgument)
		}
		iss := strings.TrimSpace(oidc.Issuer)
		if iss == "" || !strings.HasPrefix(iss, "https://") || strings.TrimSpace(oidc.ClientID) == "" {
			return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: OIDC requires https issuer and clientId", workloadfed.ErrInvalidArgument)
		}
		clean := *oidc
		clean.Issuer = iss
		clean.ClientID = strings.TrimSpace(oidc.ClientID)
		clean.ClientSecretRef = strings.TrimSpace(oidc.ClientSecretRef)
		clean.DiscoveryURL = strings.TrimSpace(oidc.DiscoveryURL)
		defaultOrigin := clean.Issuer
		if clean.DiscoveryURL != "" {
			if _, uerr := workloadfed.OriginOfURL(clean.DiscoveryURL); uerr != nil {
				return "", workloadfed.TransportTrust{}, nil, nil, uerr
			}
			defaultOrigin = clean.DiscoveryURL
		}
		normTrust, err = workloadfed.NormalizeTransportTrust(rawTrust, defaultOrigin, true)
		if err != nil {
			return "", workloadfed.TransportTrust{}, nil, nil, err
		}
		oidcJSON, err = json.Marshal(clean)
		if err != nil {
			return "", workloadfed.TransportTrust{}, nil, nil, err
		}
		return clean.Issuer, normTrust, oidcJSON, []byte(`{}`), nil

	case workloadfed.HumanProtocolSAML:
		if saml == nil || oidc != nil {
			return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: SAML HUMAN_LOGIN requires saml config exclusively", workloadfed.ErrInvalidArgument)
		}
		entityID := strings.TrimSpace(saml.EntityID)
		if entityID == "" || (!strings.HasPrefix(entityID, "https://") && !strings.HasPrefix(entityID, "urn:")) {
			return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: SAML entityId must be https:// or urn:", workloadfed.ErrInvalidArgument)
		}
		clean := *saml
		clean.EntityID = entityID
		clean.MetadataRef = strings.TrimSpace(saml.MetadataRef)
		clean.MetadataURL = strings.TrimSpace(saml.MetadataURL)
		clean.NameIDFormat = strings.TrimSpace(saml.NameIDFormat)
		if clean.MetadataRef == "" && clean.MetadataURL == "" {
			return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: SAML requires metadataRef or metadataUrl", workloadfed.ErrInvalidArgument)
		}
		if clean.MetadataRef != "" && clean.MetadataURL != "" {
			return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: SAML metadataRef and metadataUrl are mutually exclusive", workloadfed.ErrInvalidArgument)
		}
		allowTrust := clean.MetadataURL != ""
		normTrust, err = workloadfed.NormalizeTransportTrust(rawTrust, clean.MetadataURL, allowTrust)
		if err != nil {
			return "", workloadfed.TransportTrust{}, nil, nil, err
		}
		samlJSON, err = json.Marshal(clean)
		if err != nil {
			return "", workloadfed.TransportTrust{}, nil, nil, err
		}
		return clean.EntityID, normTrust, []byte(`{}`), samlJSON, nil

	default:
		return "", workloadfed.TransportTrust{}, nil, nil, fmt.Errorf("%w: invalid HUMAN_LOGIN protocol", workloadfed.ErrInvalidArgument)
	}
}

func createHumanLoginProviderTx(
	ctx context.Context,
	tx pgx.Tx,
	issuer workloadfed.ExternalIssuer,
	actor string,
) (workloadfed.ExternalIssuer, error) {
	if issuer.Purpose != workloadfed.PurposeHumanLogin {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrPurposeMismatch
	}
	if issuer.AccountID == "" || strings.TrimSpace(issuer.Name) == "" || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrInvalidArgument
	}
	issuerVal, normTrust, oidcJSON, samlJSON, err := validateHumanLoginConfig(
		issuer.HumanProtocol, issuer.OIDCConfig, issuer.SAMLConfig, issuer.TransportTrust,
	)
	if err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	if issuer.ID == "" {
		issuer.ID = newWorkloadID("idp_")
	}
	if issuer.ETag == "" {
		issuer.ETag = "v1"
	}
	trustJSON, err := marshalTransportTrustJSON(normTrust)
	if err != nil {
		return workloadfed.ExternalIssuer{}, err
	}

	const q = `
INSERT INTO kaname.external_issuers (
    id, account_id, name, purpose, issuer, human_protocol,
    oidc_config, saml_config, transport_trust, state, not_after, etag
) VALUES ($1, $2, $3, 'HUMAN_LOGIN', $4, $5, $6::jsonb, $7::jsonb, $8::jsonb, 'DRAFT', $9, $10)
RETURNING id, account_id, name, purpose, issuer, human_protocol,
          oidc_config, saml_config, transport_trust, state, not_after,
          etag, object_revision, config_revision, trust_epoch,
          disabled_at, retired_at, created_at, updated_at`
	var out workloadfed.ExternalIssuer
	var purposeStr, protoStr, stateStr string
	var outOIDC, outSAML, outTrust []byte
	if err := tx.QueryRow(ctx, q,
		issuer.ID, issuer.AccountID, issuer.Name, issuerVal, string(issuer.HumanProtocol),
		oidcJSON, samlJSON, trustJSON, issuer.NotAfter, issuer.ETag,
	).Scan(
		&out.ID, &out.AccountID, &out.Name, &purposeStr, &out.Issuer, &protoStr,
		&outOIDC, &outSAML, &outTrust, &stateStr, &out.NotAfter,
		&out.ETag, &out.ObjectRevision, &out.ConfigRevision, &out.TrustEpoch,
		&out.DisabledAt, &out.RetiredAt, &out.CreatedAt, &out.UpdatedAt,
	); err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "IdentityProvider", issuer.ID)
	}
	out.Purpose = workloadfed.Purpose(purposeStr)
	out.HumanProtocol = workloadfed.HumanProtocol(protoStr)
	out.State = workloadfed.IssuerState(stateStr)
	out.OIDCConfig = unmarshalOidcConfigJSON(outOIDC)
	out.SAMLConfig = unmarshalSamlConfigJSON(outSAML)
	out.TransportTrust = unmarshalTransportTrustJSON(outTrust)

	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.identity_provider.created",
		TenantAccountID: out.AccountID,
		Payload: map[string]any{
			"actor":           actor,
			"purpose":         string(out.Purpose),
			"provider_id":     out.ID,
			"human_protocol":  string(out.HumanProtocol),
			"config_revision": out.ConfigRevision,
			"trust_epoch":     out.TrustEpoch,
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	return out, nil
}

func updateHumanLoginConfigTx(
	ctx context.Context,
	tx pgx.Tx,
	issuer workloadfed.ExternalIssuer,
	expectedETag string,
	actor string,
) (workloadfed.ExternalIssuer, error) {
	if issuer.ID == "" || issuer.AccountID == "" || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrInvalidArgument
	}
	var cur workloadfed.ExternalIssuer
	var purposeStr, protoStr, stateStr string
	err := tx.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer, COALESCE(human_protocol, ''), state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR UPDATE`, issuer.ID, issuer.AccountID).Scan(
		&cur.ID, &cur.AccountID, &cur.Name, &purposeStr, &cur.Issuer, &protoStr, &stateStr,
		&cur.NotAfter, &cur.ETag, &cur.ObjectRevision, &cur.ConfigRevision, &cur.TrustEpoch,
		&cur.DisabledAt, &cur.RetiredAt, &cur.CreatedAt, &cur.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "IdentityProvider", issuer.ID)
	}
	cur.Purpose = workloadfed.Purpose(purposeStr)
	cur.HumanProtocol = workloadfed.HumanProtocol(protoStr)
	cur.State = workloadfed.IssuerState(stateStr)
	if cur.Purpose != workloadfed.PurposeHumanLogin {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrPurposeMismatch
	}
	if expectedETag != "" && cur.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrETagMismatch
	}
	if cur.State == workloadfed.IssuerStateRetired {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrChainInactive
	}
	if issuer.HumanProtocol != "" && issuer.HumanProtocol != cur.HumanProtocol {
		return workloadfed.ExternalIssuer{}, fmt.Errorf("%w: protocol is immutable", workloadfed.ErrInvalidArgument)
	}
	issuerVal, normTrust, oidcJSON, samlJSON, err := validateHumanLoginConfig(
		cur.HumanProtocol, issuer.OIDCConfig, issuer.SAMLConfig, issuer.TransportTrust,
	)
	if err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	if issuerVal != cur.Issuer {
		return workloadfed.ExternalIssuer{}, fmt.Errorf("%w: issuer / entityId is immutable after creation", workloadfed.ErrInvalidArgument)
	}
	trustJSON, err := marshalTransportTrustJSON(normTrust)
	if err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	newObjRev := cur.ObjectRevision + 1
	newCfgRev := cur.ConfigRevision + 1
	newETag := fmt.Sprintf("v%d", newObjRev)
	notAfter := cur.NotAfter
	if issuer.NotAfter != nil {
		notAfter = issuer.NotAfter
	}
	if err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET oidc_config = $1::jsonb,
       saml_config = $2::jsonb,
       transport_trust = $3::jsonb,
       not_after = $4,
       object_revision = $5,
       config_revision = $6,
       etag = $7,
       updated_at = now()
 WHERE id = $8
RETURNING updated_at`,
		oidcJSON, samlJSON, trustJSON, notAfter, newObjRev, newCfgRev, newETag, cur.ID,
	).Scan(&cur.UpdatedAt); err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "IdentityProvider", cur.ID)
	}
	cur.ObjectRevision = newObjRev
	cur.ConfigRevision = newCfgRev
	cur.ETag = newETag
	cur.NotAfter = notAfter
	cur.OIDCConfig = unmarshalOidcConfigJSON(oidcJSON)
	cur.SAMLConfig = unmarshalSamlConfigJSON(samlJSON)
	cur.TransportTrust = normTrust

	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.identity_provider.config_updated",
		TenantAccountID: cur.AccountID,
		Payload: map[string]any{
			"actor":           actor,
			"purpose":         string(cur.Purpose),
			"provider_id":     cur.ID,
			"config_revision": cur.ConfigRevision,
			"object_revision": cur.ObjectRevision,
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	return cur, nil
}

func enableHumanLoginProviderTx(
	ctx context.Context,
	tx pgx.Tx,
	providerID, accountID, expectedETag, actor string,
	humanLoginRuntimeEnabled bool,
) (workloadfed.ExternalIssuer, error) {
	if providerID == "" || accountID == "" || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrInvalidArgument
	}
	var cur workloadfed.ExternalIssuer
	var purposeStr, protoStr, stateStr string
	var lastTestRaw []byte
	err := tx.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer, COALESCE(human_protocol, ''), state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       last_test_result, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR UPDATE`, providerID, accountID).Scan(
		&cur.ID, &cur.AccountID, &cur.Name, &purposeStr, &cur.Issuer, &protoStr, &stateStr,
		&cur.NotAfter, &cur.ETag, &cur.ObjectRevision, &cur.ConfigRevision, &cur.TrustEpoch,
		&lastTestRaw, &cur.DisabledAt, &cur.RetiredAt, &cur.CreatedAt, &cur.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "IdentityProvider", providerID)
	}
	cur.Purpose = workloadfed.Purpose(purposeStr)
	cur.HumanProtocol = workloadfed.HumanProtocol(protoStr)
	cur.State = workloadfed.IssuerState(stateStr)
	cur.LastTestResult = unmarshalTestSummaryJSON(lastTestRaw)
	if cur.Purpose != workloadfed.PurposeHumanLogin {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrPurposeMismatch
	}
	if !humanLoginRuntimeEnabled {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrHumanLoginDisabled
	}
	if expectedETag != "" && cur.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrETagMismatch
	}
	if cur.State != workloadfed.IssuerStateDraft && cur.State != workloadfed.IssuerStateDisabled {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrChainInactive
	}
	if cur.LastTestResult == nil || !cur.LastTestResult.Passed || cur.LastTestResult.TestedRevision != cur.ConfigRevision {
		return workloadfed.ExternalIssuer{}, fmt.Errorf("%w: HUMAN_LOGIN config revision %d must pass :test before enable", workloadfed.ErrChainInactive, cur.ConfigRevision)
	}
	newObjRev := cur.ObjectRevision + 1
	newETag := fmt.Sprintf("v%d", newObjRev)
	newEpoch := cur.TrustEpoch
	if cur.State == workloadfed.IssuerStateDisabled {
		newEpoch++
	}
	if err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET state = 'ENABLED',
       object_revision = $1,
       etag = $2,
       trust_epoch = $3,
       updated_at = now()
 WHERE id = $4
RETURNING updated_at`, newObjRev, newETag, newEpoch, cur.ID).Scan(&cur.UpdatedAt); err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "IdentityProvider", cur.ID)
	}
	cur.State = workloadfed.IssuerStateEnabled
	cur.ObjectRevision = newObjRev
	cur.ETag = newETag
	cur.TrustEpoch = newEpoch

	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.identity_provider.enabled",
		TenantAccountID: cur.AccountID,
		Payload: map[string]any{
			"actor":           actor,
			"purpose":         string(cur.Purpose),
			"provider_id":     cur.ID,
			"config_revision": cur.ConfigRevision,
			"trust_epoch":     cur.TrustEpoch,
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	return cur, nil
}

// GetIdentityProviderByID loads a single account-scoped IdentityProvider (WORKLOAD
// or HUMAN_LOGIN) with its policies, snapshot metadata, keys, and SA binding counts.
func (r *WorkloadFederationRepo) GetIdentityProviderByID(
	ctx context.Context,
	providerID string,
) (workloadfed.ExternalIssuerDetails, error) {
	if strings.TrimSpace(providerID) == "" {
		return workloadfed.ExternalIssuerDetails{}, workloadfed.ErrInvalidArgument
	}
	var iss workloadfed.ExternalIssuer
	var purposeStr, profStr, audStr, protoStr, stateStr string
	var oidcRaw, samlRaw, trustRaw, lastTestRaw []byte
	err := r.pool.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer,
       COALESCE(profile, ''), COALESCE(assertion_audience, ''),
       COALESCE(human_protocol, ''), oidc_config, saml_config,
       transport_trust, verification_profile_id, state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       last_test_result, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1`, providerID).Scan(
		&iss.ID, &iss.AccountID, &iss.Name, &purposeStr, &iss.Issuer,
		&profStr, &audStr, &protoStr, &oidcRaw, &samlRaw,
		&trustRaw, &iss.VerificationProfileID, &stateStr,
		&iss.NotAfter, &iss.ETag, &iss.ObjectRevision, &iss.ConfigRevision, &iss.TrustEpoch,
		&lastTestRaw, &iss.DisabledAt, &iss.RetiredAt, &iss.CreatedAt, &iss.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuerDetails{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuerDetails{}, wrapPgErr(err, "IdentityProvider", providerID)
	}
	iss.Purpose = workloadfed.Purpose(purposeStr)
	iss.Profile = workloadfed.Profile(profStr)
	iss.AssertionAudience = audStr
	iss.HumanProtocol = workloadfed.HumanProtocol(protoStr)
	iss.OIDCConfig = unmarshalOidcConfigJSON(oidcRaw)
	iss.SAMLConfig = unmarshalSamlConfigJSON(samlRaw)
	iss.TransportTrust = unmarshalTransportTrustJSON(trustRaw)
	iss.State = workloadfed.IssuerState(stateStr)
	iss.LastTestResult = unmarshalTestSummaryJSON(lastTestRaw)

	return r.hydrateIdentityProviderDetails(ctx, iss)
}

// ListIdentityProviders returns a deterministic page of account-scoped
// IdentityProviders with optional purpose filtering (kaname#1185, ADR-0008).
func (r *WorkloadFederationRepo) ListIdentityProviders(
	ctx context.Context,
	accountID string,
	purposeFilter workloadfed.Purpose,
	pageSize int,
	pageToken string,
) ([]workloadfed.ExternalIssuerDetails, string, error) {
	if accountID == "" {
		return nil, "", workloadfed.ErrInvalidArgument
	}
	if purposeFilter != "" && !purposeFilter.Valid() {
		return nil, "", workloadfed.ErrInvalidArgument
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}

	var rows pgx.Rows
	var err error
	if purposeFilter != "" {
		rows, err = r.pool.Query(ctx, `
SELECT id, account_id, name, purpose, issuer,
       COALESCE(profile, ''), COALESCE(assertion_audience, ''),
       COALESCE(human_protocol, ''), oidc_config, saml_config,
       transport_trust, verification_profile_id, state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       last_test_result, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE account_id = $1 AND purpose = $2 AND id > $3
 ORDER BY id ASC
 LIMIT $4`, accountID, string(purposeFilter), pageToken, pageSize+1)
	} else {
		rows, err = r.pool.Query(ctx, `
SELECT id, account_id, name, purpose, issuer,
       COALESCE(profile, ''), COALESCE(assertion_audience, ''),
       COALESCE(human_protocol, ''), oidc_config, saml_config,
       transport_trust, verification_profile_id, state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       last_test_result, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE account_id = $1 AND id > $2
 ORDER BY id ASC
 LIMIT $3`, accountID, pageToken, pageSize+1)
	}
	if err != nil {
		return nil, "", wrapPgErr(err, "IdentityProvider", accountID)
	}
	defer rows.Close()

	var issuers []workloadfed.ExternalIssuer
	for rows.Next() {
		var iss workloadfed.ExternalIssuer
		var purposeStr, profStr, audStr, protoStr, stateStr string
		var oidcRaw, samlRaw, trustRaw, lastTestRaw []byte
		if err := rows.Scan(
			&iss.ID, &iss.AccountID, &iss.Name, &purposeStr, &iss.Issuer,
			&profStr, &audStr, &protoStr, &oidcRaw, &samlRaw,
			&trustRaw, &iss.VerificationProfileID, &stateStr,
			&iss.NotAfter, &iss.ETag, &iss.ObjectRevision, &iss.ConfigRevision, &iss.TrustEpoch,
			&lastTestRaw, &iss.DisabledAt, &iss.RetiredAt, &iss.CreatedAt, &iss.UpdatedAt,
		); err != nil {
			return nil, "", wrapPgErr(err, "IdentityProvider", accountID)
		}
		iss.Purpose = workloadfed.Purpose(purposeStr)
		iss.Profile = workloadfed.Profile(profStr)
		iss.AssertionAudience = audStr
		iss.HumanProtocol = workloadfed.HumanProtocol(protoStr)
		iss.OIDCConfig = unmarshalOidcConfigJSON(oidcRaw)
		iss.SAMLConfig = unmarshalSamlConfigJSON(samlRaw)
		iss.TransportTrust = unmarshalTransportTrustJSON(trustRaw)
		iss.State = workloadfed.IssuerState(stateStr)
		iss.LastTestResult = unmarshalTestSummaryJSON(lastTestRaw)
		issuers = append(issuers, iss)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}

	var nextToken string
	if len(issuers) > pageSize {
		issuers = issuers[:pageSize]
		nextToken = issuers[len(issuers)-1].ID
	}

	out := make([]workloadfed.ExternalIssuerDetails, 0, len(issuers))
	for _, iss := range issuers {
		det, herr := r.hydrateIdentityProviderDetails(ctx, iss)
		if herr != nil {
			return nil, "", herr
		}
		out = append(out, det)
	}
	return out, nextToken, nil
}

func (r *WorkloadFederationRepo) hydrateIdentityProviderDetails(
	ctx context.Context,
	iss workloadfed.ExternalIssuer,
) (workloadfed.ExternalIssuerDetails, error) {
	det := workloadfed.ExternalIssuerDetails{
		Issuer:             iss,
		SnapshotsByVersion: make(map[int64]workloadfed.PolicySnapshotMeta),
		RevokedKeyIDs:      make(map[string]bool),
		ActiveBindingsBySA: make(map[string]int64),
	}
	if iss.Purpose != workloadfed.PurposeWorkload {
		return det, nil
	}

	pRows, perr := r.pool.Query(ctx, `
SELECT p.provider_id, p.version, p.account_id, p.digest, p.trust_mode,
       p.source_config, p.transport_trust, p.verification_profile_id,
       p.allowed_algorithms, p.max_jwt_lifetime_seconds, p.max_access_token_ttl_seconds,
       p.claim_rules, p.not_after, p.active_generation, p.created_at,
       s.confirmed_at, s.stale_after,
       (SELECT count(*) FROM kaname.external_issuer_keyset_snapshot_keys sk
         WHERE sk.provider_id = p.provider_id
           AND sk.policy_version = p.version
           AND sk.generation = p.active_generation) AS key_count
  FROM kaname.external_issuer_policies p
  LEFT JOIN kaname.external_issuer_keyset_snapshots s
    ON s.provider_id = p.provider_id
   AND s.policy_version = p.version
   AND s.generation = p.active_generation
 WHERE p.provider_id = $1 AND p.account_id = $2
 ORDER BY p.version ASC`, iss.ID, iss.AccountID)
	if perr != nil {
		return det, wrapPgErr(perr, "ExternalIssuerPolicy", iss.ID)
	}
	for pRows.Next() {
		var p workloadfed.IssuerPolicy
		var modeStr string
		var srcRaw, trustRaw, rulesRaw []byte
		var confirmedAt, staleAfter *time.Time
		var keyCount int64
		if err := pRows.Scan(
			&p.ProviderID, &p.Version, &p.AccountID, &p.Digest, &modeStr,
			&srcRaw, &trustRaw, &p.VerificationProfileID,
			&p.AllowedAlgorithms, &p.MaxJWTLifetimeSeconds,
			&p.MaxAccessTokenTTLSeconds, &rulesRaw, &p.NotAfter,
			&p.ActiveGeneration, &p.CreatedAt,
			&confirmedAt, &staleAfter, &keyCount,
		); err != nil {
			pRows.Close()
			return det, wrapPgErr(err, "ExternalIssuerPolicy", iss.ID)
		}
		p.TrustMode = workloadfed.TrustMode(modeStr)
		if len(srcRaw) > 0 {
			_ = json.Unmarshal(srcRaw, &p.SourceConfig)
		}
		p.TransportTrust = unmarshalTransportTrustJSON(trustRaw)
		if len(rulesRaw) > 0 {
			_ = json.Unmarshal(rulesRaw, &p.ClaimRules)
		}
		det.Policies = append(det.Policies, p)
		det.SnapshotsByVersion[p.Version] = workloadfed.PolicySnapshotMeta{
			Generation:  p.ActiveGeneration,
			ConfirmedAt: confirmedAt,
			StaleAfter:  staleAfter,
			KeyCount:    int(keyCount),
		}
	}
	pRows.Close()

	kRows, kerr := r.pool.Query(ctx, `
SELECT k.id, k.provider_id, k.kid, k.thumbprint_sha256, k.algorithm,
       k.public_key_pem, k.not_before, k.not_after, k.created_at,
       EXISTS (
           SELECT 1 FROM kaname.external_issuer_key_revocations kr
            WHERE kr.provider_id = k.provider_id
              AND (kr.key_id = k.id OR kr.thumbprint_sha256 = k.thumbprint_sha256)
       ) AS revoked
  FROM kaname.external_issuer_keys k
 WHERE k.provider_id = $1
 ORDER BY k.created_at ASC, k.id ASC`, iss.ID)
	if kerr != nil {
		return det, wrapPgErr(kerr, "ExternalIssuerKey", iss.ID)
	}
	for kRows.Next() {
		var k workloadfed.IssuerKey
		var revoked bool
		if err := kRows.Scan(
			&k.ID, &k.ProviderID, &k.KID, &k.ThumbprintSHA256, &k.Algorithm,
			&k.PublicKeyPEM, &k.NotBefore, &k.NotAfter, &k.CreatedAt, &revoked,
		); err != nil {
			kRows.Close()
			return det, wrapPgErr(kerr, "ExternalIssuerKey", iss.ID)
		}
		det.Keys = append(det.Keys, k)
		if revoked {
			det.RevokedKeyIDs[k.ID] = true
		}
	}
	kRows.Close()

	bRows, berr := r.pool.Query(ctx, `
SELECT sva_id, count(*)
  FROM kaname.federated_subject_bindings
 WHERE provider_id = $1 AND account_id = $2
 GROUP BY sva_id`, iss.ID, iss.AccountID)
	if berr != nil {
		return det, wrapPgErr(berr, "FederatedSubjectBinding", iss.ID)
	}
	for bRows.Next() {
		var svaID string
		var cnt int64
		if err := bRows.Scan(&svaID, &cnt); err != nil {
			bRows.Close()
			return det, wrapPgErr(err, "FederatedSubjectBinding", iss.ID)
		}
		det.ActiveBindingsBySA[svaID] = cnt
		det.ActiveBindings += cnt
	}
	if err := bRows.Err(); err != nil {
		bRows.Close()
		return det, wrapPgErr(err, "FederatedSubjectBinding", iss.ID)
	}
	bRows.Close()
	return det, nil
}

// SaveProviderTestResult persists the latest non-secret :test outcome on the
// IdentityProvider row and records an audit event without changing ETag or state.
func (r *WorkloadFederationRepo) SaveProviderTestResult(
	ctx context.Context,
	providerID, accountID, actor string,
	summary workloadfed.TestSummary,
) error {
	if providerID == "" || accountID == "" || actor == "" {
		return workloadfed.ErrInvalidArgument
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	return pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var purposeStr string
		err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET last_test_result = $1::jsonb
 WHERE id = $2 AND account_id = $3
RETURNING purpose`, raw, providerID, accountID).Scan(&purposeStr)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "IdentityProvider", providerID)
		}
		return insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.identity_provider.tested",
			TenantAccountID: accountID,
			Payload: map[string]any{
				"actor":           actor,
				"purpose":         purposeStr,
				"provider_id":     providerID,
				"passed":          summary.Passed,
				"tested_revision": summary.TestedRevision,
				"tls_status":      summary.TLSCheck.Status,
				"metadata_status": summary.MetadataCheck.Status,
				"keys_status":     summary.KeysCheck.Status,
			},
		})
	})
}
