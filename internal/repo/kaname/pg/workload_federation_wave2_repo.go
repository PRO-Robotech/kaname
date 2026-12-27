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

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// newWorkloadID generates a cryptographically random identifier matching
// `^wi[pkr]_[a-zA-Z0-9_-]{3,60}$` (22 crockford base32 characters after prefix).
func newWorkloadID(prefix string) string {
	return prefix + strings.TrimPrefix(newAuditEventID(), "evt_")
}

// PublishOIDCKeyset adapts PublishKeysetSnapshotIdempotent to workloadfed.OIDCSyncStore.
func (r *WorkloadFederationRepo) PublishOIDCKeyset(
	ctx context.Context,
	req workloadfed.OIDCPublishRequest,
) (workloadfed.KeysetSnapshot, bool, error) {
	return r.PublishKeysetSnapshotIdempotent(ctx, PublishKeysetInput{
		ProviderID:         req.ProviderID,
		PolicyVersion:      req.PolicyVersion,
		ExpectedGeneration: req.ExpectedGeneration,
		Keys:               req.Keys,
		FreshnessWindow:    req.FreshnessWindow,
		Actor:              req.Actor,
	})
}

// RefreshSnapshotFreshness updates confirmed_at and stale_after on the active
// generation of an OIDC_JWKS policy using CAS on expectedGeneration without
// creating a new generation (used on HTTP 304 Not Modified or identical JWKS confirmation).
func (r *WorkloadFederationRepo) RefreshSnapshotFreshness(
	ctx context.Context,
	providerID string,
	policyVersion, expectedGeneration int64,
	freshnessWindow time.Duration,
	actor string,
) (workloadfed.KeysetSnapshot, error) {
	if providerID == "" || policyVersion < 1 || expectedGeneration < 1 || actor == "" {
		return workloadfed.KeysetSnapshot{}, workloadfed.ErrInvalidArgument
	}
	if freshnessWindow <= 0 {
		freshnessWindow = workloadfed.DefaultSnapshotFreshness
	}

	var out workloadfed.KeysetSnapshot
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var accountID, stateStr string
		err := tx.QueryRow(ctx, `
SELECT account_id, state
  FROM kaname.external_issuers
 WHERE id = $1
   FOR KEY SHARE`, providerID).Scan(&accountID, &stateStr)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", providerID)
		}
		if stateStr == string(workloadfed.IssuerStateDisabled) || stateStr == string(workloadfed.IssuerStateRetired) {
			return workloadfed.ErrChainInactive
		}

		var activeGen int64
		var trustMode string
		err = tx.QueryRow(ctx, `
SELECT active_generation, trust_mode
  FROM kaname.external_issuer_policies
 WHERE provider_id = $1 AND version = $2
   FOR UPDATE`, providerID, policyVersion).Scan(&activeGen, &trustMode)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerPolicy", providerID)
		}
		if trustMode != string(workloadfed.TrustModeOIDCJWKS) {
			return fmt.Errorf("%w: freshness refresh only applies to OIDC_JWKS", workloadfed.ErrInvalidArgument)
		}
		if activeGen != expectedGeneration {
			return workloadfed.ErrGenerationConflict
		}

		var dbNow time.Time
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&dbNow); err != nil {
			return wrapPgErr(err, "ExternalIssuerKeysetSnapshot", providerID)
		}
		staleAfter := dbNow.UTC().Add(freshnessWindow)

		var checksum string
		var createdAt time.Time
		err = tx.QueryRow(ctx, `
UPDATE kaname.external_issuer_keyset_snapshots
   SET confirmed_at = $1,
       stale_after = $2
 WHERE provider_id = $3 AND policy_version = $4 AND generation = $5
RETURNING checksum_sha256, created_at`,
			dbNow.UTC(), staleAfter, providerID, policyVersion, expectedGeneration,
		).Scan(&checksum, &createdAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrGenerationConflict
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerKeysetSnapshot", providerID)
		}

		if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.keyset_confirmed",
			TenantAccountID: accountID,
			Payload: map[string]any{
				"actor":             actor,
				"provider_id":       providerID,
				"policy_version":    policyVersion,
				"keyset_generation": expectedGeneration,
				"checksum_sha256":   checksum,
			},
		}); err != nil {
			return err
		}

		out = workloadfed.KeysetSnapshot{
			ProviderID:     providerID,
			PolicyVersion:  policyVersion,
			Generation:     expectedGeneration,
			ChecksumSHA256: checksum,
			ConfirmedAt:    dbNow.UTC(),
			StaleAfter:     &staleAfter,
			CreatedAt:      createdAt,
		}
		return nil
	})
	return out, err
}

// GetKeysetStatus returns trust-source metadata and active snapshot status for
// one (provider_id, policy_version) pair.
func (r *WorkloadFederationRepo) GetKeysetStatus(
	ctx context.Context,
	providerID string,
	policyVersion int64,
) (workloadfed.KeysetStatus, error) {
	if providerID == "" || policyVersion < 1 {
		return workloadfed.KeysetStatus{}, workloadfed.ErrInvalidArgument
	}
	const q = `
SELECT i.account_id, i.issuer, i.state,
       p.trust_mode, p.source_config, p.allowed_algorithms, p.active_generation,
       s.checksum_sha256, s.confirmed_at, s.stale_after,
       (SELECT count(*) FROM kaname.external_issuer_keyset_snapshot_keys sk
         WHERE sk.provider_id = p.provider_id
           AND sk.policy_version = p.version
           AND sk.generation = p.active_generation) AS key_count
  FROM kaname.external_issuers i
  JOIN kaname.external_issuer_policies p
    ON p.provider_id = i.id AND p.version = $2
  LEFT JOIN kaname.external_issuer_keyset_snapshots s
    ON s.provider_id = p.provider_id
   AND s.policy_version = p.version
   AND s.generation = p.active_generation
 WHERE i.id = $1`
	var out workloadfed.KeysetStatus
	var stateStr, modeStr string
	var srcRaw []byte
	var checksum *string
	var keyCount int64
	err := r.pool.QueryRow(ctx, q, providerID, policyVersion).Scan(
		&out.AccountID, &out.Issuer, &stateStr,
		&modeStr, &srcRaw, &out.AllowedAlgs, &out.ActiveGeneration,
		&checksum, &out.ConfirmedAt, &out.StaleAfter,
		&keyCount,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.KeysetStatus{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.KeysetStatus{}, wrapPgErr(err, "ExternalIssuerPolicy", providerID)
	}
	out.ProviderID = providerID
	out.PolicyVersion = policyVersion
	out.IssuerState = workloadfed.IssuerState(stateStr)
	out.TrustMode = workloadfed.TrustMode(modeStr)
	out.ChecksumSHA256 = derefString(checksum)
	out.KeyCount = int(keyCount)
	if len(srcRaw) > 0 {
		if err := json.Unmarshal(srcRaw, &out.SourceConfig); err != nil {
			return workloadfed.KeysetStatus{}, fmt.Errorf("workloadfed: decode source_config: %w", err)
		}
	}
	return out, nil
}

// ListActiveOIDCPolicies returns all non-expired OIDC_JWKS WORKLOAD policies on
// PENDING_KEYS or ACTIVE identity providers for background synchronization.
func (r *WorkloadFederationRepo) ListActiveOIDCPolicies(ctx context.Context) ([]workloadfed.OIDCPolicyTarget, error) {
	const q = `
SELECT i.id, i.account_id, i.issuer,
       p.version, p.digest, p.source_config, p.transport_trust,
       p.allowed_algorithms, p.active_generation,
       s.checksum_sha256, s.stale_after
  FROM kaname.external_issuers i
  JOIN kaname.external_issuer_policies p ON p.provider_id = i.id
  LEFT JOIN kaname.external_issuer_keyset_snapshots s
    ON s.provider_id = p.provider_id
   AND s.policy_version = p.version
   AND s.generation = p.active_generation
 WHERE i.purpose = 'WORKLOAD'
   AND i.state IN ('PENDING_KEYS', 'ACTIVE')
   AND (i.not_after IS NULL OR i.not_after > now())
   AND p.trust_mode = 'OIDC_JWKS'
   AND (p.not_after IS NULL OR p.not_after > now())
 ORDER BY i.id ASC, p.version ASC`
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, wrapPgErr(err, "ExternalIssuerPolicy", "oidc_list")
	}
	defer rows.Close()

	var out []workloadfed.OIDCPolicyTarget
	for rows.Next() {
		var t workloadfed.OIDCPolicyTarget
		var srcRaw, trustRaw []byte
		var checksum *string
		if err := rows.Scan(
			&t.ProviderID, &t.AccountID, &t.Issuer,
			&t.PolicyVersion, &t.PolicyDigest, &srcRaw, &trustRaw,
			&t.AllowedAlgs, &t.ActiveGeneration,
			&checksum, &t.StaleAfter,
		); err != nil {
			return nil, wrapPgErr(err, "ExternalIssuerPolicy", "oidc_scan")
		}
		t.ChecksumSHA256 = derefString(checksum)
		if len(srcRaw) > 0 {
			if err := json.Unmarshal(srcRaw, &t.SourceConfig); err != nil {
				return nil, fmt.Errorf("workloadfed: decode source_config: %w", err)
			}
		}
		t.TransportTrust = unmarshalTransportTrustJSON(trustRaw)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListInvalidationEventsAfter reads committed federation invalidation events
// strictly after afterSeq in ascending sequence order.
func (r *WorkloadFederationRepo) ListInvalidationEventsAfter(
	ctx context.Context,
	afterSeq int64,
	limit int,
) ([]workloadfed.InvalidationEvent, error) {
	if afterSeq < 0 {
		afterSeq = 0
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	const q = `
SELECT seq, event_id, kind, account_id, object_id, object_revision, committed_at
  FROM kaname.federation_invalidation_events
 WHERE seq > $1
 ORDER BY seq ASC
 LIMIT $2`
	rows, err := r.pool.Query(ctx, q, afterSeq, limit)
	if err != nil {
		return nil, wrapPgErr(err, "FederationInvalidationEvent", "cursor")
	}
	defer rows.Close()

	out := make([]workloadfed.InvalidationEvent, 0)
	for rows.Next() {
		var ev workloadfed.InvalidationEvent
		var kindStr string
		if err := rows.Scan(
			&ev.Seq, &ev.EventID, &kindStr, &ev.AccountID, &ev.ObjectID, &ev.ObjectRevision, &ev.CommittedAt,
		); err != nil {
			return nil, wrapPgErr(err, "FederationInvalidationEvent", "scan")
		}
		ev.Kind = workloadfed.InvalidationKind(kindStr)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// CountNonRetiredIssuers returns the number of non-RETIRED external issuers
// registered under accountID (used by Account.Delete dependency guard).
func (r *WorkloadFederationRepo) CountNonRetiredIssuers(ctx context.Context, accountID string) (int64, error) {
	if accountID == "" {
		return 0, workloadfed.ErrInvalidArgument
	}
	var count int64
	if err := r.pool.QueryRow(ctx, `
SELECT count(*)
  FROM kaname.external_issuers
 WHERE account_id = $1 AND state <> 'RETIRED'`, accountID).Scan(&count); err != nil {
		return 0, wrapPgErr(err, "ExternalIssuer", accountID)
	}
	return count, nil
}

// ListExternalIssuers returns a deterministic page of account-scoped external
// issuers with their policies, keys, and revocation flags (for Account.Get).
func (r *WorkloadFederationRepo) ListExternalIssuers(
	ctx context.Context,
	accountID, providerID string,
	pageSize int,
	pageToken string,
) ([]workloadfed.ExternalIssuerDetails, string, error) {
	if accountID == "" {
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
	if strings.TrimSpace(providerID) != "" {
		rows, err = r.pool.Query(ctx, `
SELECT id, account_id, name, purpose, issuer, profile, assertion_audience,
       transport_trust, verification_profile_id, state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE account_id = $1 AND purpose = 'WORKLOAD' AND id = $2
 ORDER BY id ASC`, accountID, providerID)
	} else {
		rows, err = r.pool.Query(ctx, `
SELECT id, account_id, name, purpose, issuer, profile, assertion_audience,
       transport_trust, verification_profile_id, state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE account_id = $1 AND purpose = 'WORKLOAD' AND id > $2
 ORDER BY id ASC
 LIMIT $3`, accountID, pageToken, pageSize+1)
	}
	if err != nil {
		return nil, "", wrapPgErr(err, "ExternalIssuer", accountID)
	}
	defer rows.Close()

	var issuers []workloadfed.ExternalIssuer
	for rows.Next() {
		var iss workloadfed.ExternalIssuer
		var purposeStr, profStr, stateStr string
		var trustRaw []byte
		if err := rows.Scan(
			&iss.ID, &iss.AccountID, &iss.Name, &purposeStr, &iss.Issuer, &profStr,
			&iss.AssertionAudience, &trustRaw, &iss.VerificationProfileID, &stateStr,
			&iss.NotAfter, &iss.ETag, &iss.ObjectRevision, &iss.ConfigRevision,
			&iss.TrustEpoch, &iss.DisabledAt, &iss.RetiredAt,
			&iss.CreatedAt, &iss.UpdatedAt,
		); err != nil {
			return nil, "", wrapPgErr(err, "ExternalIssuer", accountID)
		}
		iss.Purpose = workloadfed.Purpose(purposeStr)
		iss.Profile = workloadfed.Profile(profStr)
		iss.State = workloadfed.IssuerState(stateStr)
		iss.TransportTrust = unmarshalTransportTrustJSON(trustRaw)
		issuers = append(issuers, iss)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}

	var nextToken string
	if providerID == "" && len(issuers) > pageSize {
		issuers = issuers[:pageSize]
		nextToken = issuers[len(issuers)-1].ID
	}

	out := make([]workloadfed.ExternalIssuerDetails, 0, len(issuers))
	for _, iss := range issuers {
		det := workloadfed.ExternalIssuerDetails{
			Issuer:        iss,
			RevokedKeyIDs: make(map[string]bool),
		}
		pRows, perr := r.pool.Query(ctx, `
SELECT provider_id, version, account_id, digest, trust_mode, source_config,
       transport_trust, verification_profile_id,
       allowed_algorithms, max_jwt_lifetime_seconds, max_access_token_ttl_seconds,
       claim_rules, not_after, active_generation, created_at
  FROM kaname.external_issuer_policies
 WHERE provider_id = $1 AND account_id = $2
 ORDER BY version ASC`, iss.ID, accountID)
		if perr != nil {
			return nil, "", wrapPgErr(perr, "ExternalIssuerPolicy", iss.ID)
		}
		for pRows.Next() {
			var p workloadfed.IssuerPolicy
			var modeStr string
			var srcRaw, trustRaw, rulesRaw []byte
			if err := pRows.Scan(
				&p.ProviderID, &p.Version, &p.AccountID, &p.Digest, &modeStr,
				&srcRaw, &trustRaw, &p.VerificationProfileID, &p.AllowedAlgorithms, &p.MaxJWTLifetimeSeconds,
				&p.MaxAccessTokenTTLSeconds, &rulesRaw, &p.NotAfter,
				&p.ActiveGeneration, &p.CreatedAt,
			); err != nil {
				pRows.Close()
				return nil, "", wrapPgErr(err, "ExternalIssuerPolicy", iss.ID)
			}
			p.TrustMode = workloadfed.TrustMode(modeStr)
			p.TransportTrust = unmarshalTransportTrustJSON(trustRaw)
			if len(srcRaw) > 0 {
				_ = json.Unmarshal(srcRaw, &p.SourceConfig)
			}
			if len(rulesRaw) > 0 {
				_ = json.Unmarshal(rulesRaw, &p.ClaimRules)
			}
			det.Policies = append(det.Policies, p)
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return nil, "", wrapPgErr(err, "ExternalIssuerPolicy", iss.ID)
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
			return nil, "", wrapPgErr(kerr, "ExternalIssuerKey", iss.ID)
		}
		for kRows.Next() {
			var k workloadfed.IssuerKey
			var revoked bool
			if err := kRows.Scan(
				&k.ID, &k.ProviderID, &k.KID, &k.ThumbprintSHA256, &k.Algorithm,
				&k.PublicKeyPEM, &k.NotBefore, &k.NotAfter, &k.CreatedAt, &revoked,
			); err != nil {
				kRows.Close()
				return nil, "", wrapPgErr(err, "ExternalIssuerKey", iss.ID)
			}
			det.Keys = append(det.Keys, k)
			if revoked {
				det.RevokedKeyIDs[k.ID] = true
			}
		}
		kRows.Close()

		det.ActiveBindingsBySA = make(map[string]int64)
		bRows, berr := r.pool.Query(ctx, `
SELECT sva_id, count(*)
  FROM kaname.federated_subject_bindings
 WHERE provider_id = $1 AND account_id = $2
 GROUP BY sva_id`, iss.ID, accountID)
		if berr != nil {
			return nil, "", wrapPgErr(berr, "FederatedSubjectBinding", iss.ID)
		}
		for bRows.Next() {
			var svaID string
			var cnt int64
			if err := bRows.Scan(&svaID, &cnt); err != nil {
				bRows.Close()
				return nil, "", wrapPgErr(err, "FederatedSubjectBinding", iss.ID)
			}
			det.ActiveBindingsBySA[svaID] = cnt
			det.ActiveBindings += cnt
		}
		if err := bRows.Err(); err != nil {
			bRows.Close()
			return nil, "", wrapPgErr(err, "FederatedSubjectBinding", iss.ID)
		}
		bRows.Close()
		out = append(out, det)
	}
	return out, nextToken, nil
}

// CreateIssuerWithInitialKeys registers a new external issuer, policy v1, and
// optional pinned initial keys atomically in one transaction (assigning a
// generated wip_ ID if issuer.ID is empty).
func (r *WorkloadFederationRepo) CreateIssuerWithInitialKeys(
	ctx context.Context,
	issuer workloadfed.ExternalIssuer,
	policy workloadfed.IssuerPolicy,
	initialKeys []workloadfed.IssuerKey,
	actor string,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	var createdIssuer workloadfed.ExternalIssuer
	var createdPolicy workloadfed.IssuerPolicy
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		createdIssuer, createdPolicy, txErr = createIssuerWithInitialKeysTx(ctx, tx, issuer, policy, initialKeys, actor)
		return txErr
	})
	return createdIssuer, createdPolicy, err
}

func createIssuerWithInitialKeysTx(
	ctx context.Context,
	tx pgx.Tx,
	issuer workloadfed.ExternalIssuer,
	policy workloadfed.IssuerPolicy,
	initialKeys []workloadfed.IssuerKey,
	actor string,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	if issuer.ID == "" {
		issuer.ID = newWorkloadID("wip_")
	}
	if issuer.AssertionAudience == "" && issuer.AccountID != "" {
		issuer.AssertionAudience = "https://iam.kaname.internal/workload-federation/" + issuer.AccountID + "/" + issuer.ID
	}
	createdIssuer, createdPolicy, err := createIssuerWithPolicyAndKeysTx(ctx, tx, issuer, policy, initialKeys, actor)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	if len(initialKeys) > 0 {
		if _, _, err := publishKeysetSnapshotTx(ctx, tx, PublishKeysetInput{
			ProviderID:         createdIssuer.ID,
			PolicyVersion:      createdPolicy.Version,
			ExpectedGeneration: 0,
			Keys:               initialKeys,
			Actor:              actor,
		}); err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
		}
		var stateStr string
		if err := tx.QueryRow(ctx, `
SELECT state, etag, object_revision, updated_at
  FROM kaname.external_issuers
 WHERE id = $1`, createdIssuer.ID).Scan(
			&stateStr, &createdIssuer.ETag, &createdIssuer.ObjectRevision, &createdIssuer.UpdatedAt,
		); err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuer", createdIssuer.ID)
		}
		createdIssuer.State = workloadfed.IssuerState(stateStr)
		createdPolicy.ActiveGeneration = 1
	}
	return createdIssuer, createdPolicy, nil
}

// PreparePolicyWithETag adds a new immutable policy version to an account's
// external issuer while enforcing ETag CAS and bumping object_revision/etag.
func (r *WorkloadFederationRepo) PreparePolicyWithETag(
	ctx context.Context,
	policy workloadfed.IssuerPolicy,
	expectedETag string,
	initialKeys []workloadfed.IssuerKey,
	actor string,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	var outIssuer workloadfed.ExternalIssuer
	var outPolicy workloadfed.IssuerPolicy
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		outIssuer, outPolicy, txErr = preparePolicyWithETagTx(ctx, tx, policy, expectedETag, initialKeys, actor, false)
		return txErr
	})
	return outIssuer, outPolicy, err
}

func preparePolicyWithETagTx(
	ctx context.Context,
	tx pgx.Tx,
	policy workloadfed.IssuerPolicy,
	expectedETag string,
	initialKeys []workloadfed.IssuerKey,
	actor string,
	fromLegacyAccountAPI bool,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	if policy.ProviderID == "" || policy.AccountID == "" || !policy.TrustMode.Valid() || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrInvalidArgument
	}
	srcJSON, err := marshalJSONObject(policy.SourceConfig)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	rulesJSON, err := marshalJSONObject(policy.ClaimRules)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}

	var outIssuer workloadfed.ExternalIssuer
	var outPolicy workloadfed.IssuerPolicy
	var purposeStr, profStr, stateStr string
	var curTrustRaw []byte
	err = tx.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer, COALESCE(profile, ''), COALESCE(assertion_audience, ''),
       transport_trust, verification_profile_id, state,
       not_after, etag, object_revision, config_revision, trust_epoch,
       disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR UPDATE`, policy.ProviderID, policy.AccountID).Scan(
		&outIssuer.ID, &outIssuer.AccountID, &outIssuer.Name, &purposeStr, &outIssuer.Issuer,
		&profStr, &outIssuer.AssertionAudience, &curTrustRaw, &outIssuer.VerificationProfileID,
		&stateStr, &outIssuer.NotAfter, &outIssuer.ETag, &outIssuer.ObjectRevision,
		&outIssuer.ConfigRevision, &outIssuer.TrustEpoch, &outIssuer.DisabledAt,
		&outIssuer.RetiredAt, &outIssuer.CreatedAt, &outIssuer.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuer", policy.ProviderID)
	}
	outIssuer.Purpose = workloadfed.Purpose(purposeStr)
	if outIssuer.Purpose != workloadfed.PurposeWorkload {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrPurposeMismatch
	}
	outIssuer.Profile = workloadfed.Profile(profStr)
	outIssuer.State = workloadfed.IssuerState(stateStr)
	outIssuer.TransportTrust = unmarshalTransportTrustJSON(curTrustRaw)
	if expectedETag != "" && outIssuer.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrETagMismatch
	}
	if outIssuer.State == workloadfed.IssuerStateDisabled || outIssuer.State == workloadfed.IssuerStateRetired {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrChainInactive
	}
	if fromLegacyAccountAPI {
		// Prevent silent loss of newer policy fields when writing via legacy Account.Update (kaname#1185 §1, ADR-0009).
		if outIssuer.TransportTrust.HasCustomCA() && len(policy.TransportTrust.Origins) == 0 {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrLegacyFieldLoss
		}
		if outIssuer.VerificationProfileID != "" && strings.TrimSpace(policy.VerificationProfileID) == "" {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrLegacyFieldLoss
		}
		if len(policy.TransportTrust.Origins) == 0 && len(outIssuer.TransportTrust.Origins) > 0 {
			hasSeparateSystemOrigins := len(outIssuer.TransportTrust.Origins) > 1
			if !hasSeparateSystemOrigins {
				if defOrigin, oerr := workloadfed.OriginOfURL(outIssuer.Issuer); oerr != nil || outIssuer.TransportTrust.Origins[0].Origin != defOrigin {
					hasSeparateSystemOrigins = true
				}
			}
			if policy.TrustMode == workloadfed.TrustModeOIDCJWKS {
				targetURL := workloadfed.DiscoveryOriginURL(outIssuer.Issuer, policy.SourceConfig)
				if _, oerr := outIssuer.TransportTrust.OriginPolicy(targetURL); oerr != nil {
					return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, oerr
				}
				policy.TransportTrust = outIssuer.TransportTrust
			} else if hasSeparateSystemOrigins {
				return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrLegacyFieldLoss
			}
		}
	}

	if policy.Version <= 0 {
		var maxVer int64
		if err := tx.QueryRow(ctx, `
SELECT COALESCE(MAX(version), 0)
  FROM kaname.external_issuer_policies
 WHERE provider_id = $1`, policy.ProviderID).Scan(&maxVer); err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuerPolicy", policy.ProviderID)
		}
		policy.Version = maxVer + 1
	}
	if policy.MaxJWTLifetimeSeconds == 0 {
		policy.MaxJWTLifetimeSeconds = int(workloadfed.DefaultMaxJWTLifetime.Seconds())
	}
	if policy.MaxAccessTokenTTLSeconds == 0 {
		policy.MaxAccessTokenTTLSeconds = int(workloadfed.MaxWorkloadAccessTokenTTL.Seconds())
	}
	allowTrust := policy.TrustMode == workloadfed.TrustModeOIDCJWKS
	normTrust, err := workloadfed.NormalizeTransportTrust(policy.TransportTrust, workloadfed.DiscoveryOriginURL(outIssuer.Issuer, policy.SourceConfig), allowTrust)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	policy.TransportTrust = normTrust
	trustJSON, err := marshalTransportTrustJSON(normTrust)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}

	var pinnedDigest []workloadfed.PinnedKeyDigestItem
	if policy.TrustMode == workloadfed.TrustModePinned {
		pinnedDigest, err = canonicalizePinnedKeysForDigest(initialKeys)
		if err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
		}
	}
	if policy.Digest == "" {
		d, derr := workloadfed.ComputePolicyDigest(workloadfed.PolicyDigestInput{
			Issuer:                   outIssuer.Issuer,
			Profile:                  outIssuer.Profile,
			AssertionAudience:        outIssuer.AssertionAudience,
			TrustMode:                policy.TrustMode,
			SourceConfig:             policy.SourceConfig,
			TransportTrust:           normTrust.DigestItems(),
			VerificationProfileID:    policy.VerificationProfileID,
			AllowedAlgorithms:        policy.AllowedAlgorithms,
			MaxJWTLifetimeSeconds:    policy.MaxJWTLifetimeSeconds,
			MaxAccessTokenTTLSeconds: policy.MaxAccessTokenTTLSeconds,
			ClaimRules:               policy.ClaimRules,
			NotAfter:                 policy.NotAfter,
			PinnedKeys:               pinnedDigest,
		})
		if derr != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, derr
		}
		policy.Digest = d
	}

	var modeStr string
	if err := tx.QueryRow(ctx, `
INSERT INTO kaname.external_issuer_policies (
    provider_id, version, account_id, provider_purpose, digest, trust_mode,
    source_config, transport_trust, verification_profile_id, allowed_algorithms,
    max_jwt_lifetime_seconds, max_access_token_ttl_seconds, claim_rules, not_after
) VALUES ($1, $2, $3, 'WORKLOAD', $4, $5, $6::jsonb, $7::jsonb, $8, $9::text[], $10, $11, $12::jsonb, $13)
RETURNING provider_id, version, account_id, digest, trust_mode, allowed_algorithms,
          max_jwt_lifetime_seconds, max_access_token_ttl_seconds, not_after,
          active_generation, created_at`,
		policy.ProviderID, policy.Version, policy.AccountID, policy.Digest,
		string(policy.TrustMode), srcJSON, trustJSON, policy.VerificationProfileID,
		policy.AllowedAlgorithms, policy.MaxJWTLifetimeSeconds,
		policy.MaxAccessTokenTTLSeconds, rulesJSON, policy.NotAfter,
	).Scan(
		&outPolicy.ProviderID, &outPolicy.Version, &outPolicy.AccountID, &outPolicy.Digest,
		&modeStr, &outPolicy.AllowedAlgorithms, &outPolicy.MaxJWTLifetimeSeconds,
		&outPolicy.MaxAccessTokenTTLSeconds, &outPolicy.NotAfter,
		&outPolicy.ActiveGeneration, &outPolicy.CreatedAt,
	); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuerPolicy", policy.ProviderID)
	}
	outPolicy.TrustMode = workloadfed.TrustMode(modeStr)
	outPolicy.SourceConfig = policy.SourceConfig
	outPolicy.TransportTrust = normTrust
	outPolicy.VerificationProfileID = policy.VerificationProfileID
	outPolicy.ClaimRules = policy.ClaimRules

	newRev := outIssuer.ObjectRevision + 1
	newETag := fmt.Sprintf("v%d", newRev)
	if err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET object_revision = $1,
       config_revision = config_revision + 1,
       trust_epoch = trust_epoch + 1,
       etag = $2,
       transport_trust = $3::jsonb,
       verification_profile_id = CASE WHEN $4 <> '' THEN $4 ELSE verification_profile_id END,
       updated_at = now()
 WHERE id = $5
RETURNING config_revision, trust_epoch, updated_at`, newRev, newETag, trustJSON, policy.VerificationProfileID, outIssuer.ID).Scan(&outIssuer.ConfigRevision, &outIssuer.TrustEpoch, &outIssuer.UpdatedAt); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuer", outIssuer.ID)
	}
	outIssuer.ObjectRevision = newRev
	outIssuer.ETag = newETag
	outIssuer.TransportTrust = normTrust
	if policy.VerificationProfileID != "" {
		outIssuer.VerificationProfileID = policy.VerificationProfileID
	}

	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.workload_federation.policy_prepared",
		TenantAccountID: outPolicy.AccountID,
		Payload: map[string]any{
			"actor":          actor,
			"purpose":        string(outIssuer.Purpose),
			"provider_id":    outPolicy.ProviderID,
			"policy_version": outPolicy.Version,
			"policy_digest":  outPolicy.Digest,
			"trust_mode":     string(outPolicy.TrustMode),
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	if len(initialKeys) > 0 {
		if _, _, err := publishKeysetSnapshotTx(ctx, tx, PublishKeysetInput{
			ProviderID:         outIssuer.ID,
			PolicyVersion:      outPolicy.Version,
			ExpectedGeneration: 0,
			Keys:               initialKeys,
			Actor:              actor,
		}); err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
		}
		var refreshedState string
		if err := tx.QueryRow(ctx, `
SELECT state, etag, object_revision, updated_at
  FROM kaname.external_issuers
 WHERE id = $1`, outIssuer.ID).Scan(
			&refreshedState, &outIssuer.ETag, &outIssuer.ObjectRevision, &outIssuer.UpdatedAt,
		); err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuer", outIssuer.ID)
		}
		outIssuer.State = workloadfed.IssuerState(refreshedState)
		outPolicy.ActiveGeneration = 1
	}
	return outIssuer, outPolicy, nil
}

// RevokeIssuerKeyWithETag revokes one issuer key across all generations under
// account scoping and ETag CAS.
func (r *WorkloadFederationRepo) RevokeIssuerKeyWithETag(
	ctx context.Context,
	providerID, accountID, keyID, reason, expectedETag, actor string,
	retainDuration time.Duration,
) (workloadfed.ExternalIssuer, workloadfed.KeyRevocation, error) {
	var outIssuer workloadfed.ExternalIssuer
	var outRev workloadfed.KeyRevocation
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		outIssuer, outRev, txErr = revokeIssuerKeyWithETagTx(ctx, tx, providerID, accountID, keyID, reason, expectedETag, actor, retainDuration)
		return txErr
	})
	return outIssuer, outRev, err
}

func revokeIssuerKeyWithETagTx(
	ctx context.Context,
	tx pgx.Tx,
	providerID, accountID, keyID, reason, expectedETag, actor string,
	retainDuration time.Duration,
) (workloadfed.ExternalIssuer, workloadfed.KeyRevocation, error) {
	if providerID == "" || accountID == "" || keyID == "" || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrInvalidArgument
	}
	if retainDuration <= 0 {
		retainDuration = 24 * time.Hour
	}

	var outIssuer workloadfed.ExternalIssuer
	var outRev workloadfed.KeyRevocation
	var purposeStr, profStr, stateStr string
	err := tx.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer, COALESCE(profile, ''), COALESCE(assertion_audience, ''), state,
       not_after, etag, object_revision, config_revision, trust_epoch, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR UPDATE`, providerID, accountID).Scan(
		&outIssuer.ID, &outIssuer.AccountID, &outIssuer.Name, &purposeStr, &outIssuer.Issuer,
		&profStr, &outIssuer.AssertionAudience, &stateStr, &outIssuer.NotAfter,
		&outIssuer.ETag, &outIssuer.ObjectRevision, &outIssuer.ConfigRevision, &outIssuer.TrustEpoch,
		&outIssuer.DisabledAt, &outIssuer.RetiredAt, &outIssuer.CreatedAt, &outIssuer.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, wrapPgErr(err, "ExternalIssuer", providerID)
	}
	outIssuer.Purpose = workloadfed.Purpose(purposeStr)
	if outIssuer.Purpose != workloadfed.PurposeWorkload {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrPurposeMismatch
	}
	outIssuer.Profile = workloadfed.Profile(profStr)
	outIssuer.State = workloadfed.IssuerState(stateStr)
	if expectedETag != "" && outIssuer.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrETagMismatch
	}

	var thumb string
	err = tx.QueryRow(ctx, `
SELECT thumbprint_sha256
  FROM kaname.external_issuer_keys
 WHERE provider_id = $1 AND id = $2
   FOR UPDATE`, providerID, keyID).Scan(&thumb)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, workloadfed.ErrUnknownKey
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, wrapPgErr(err, "ExternalIssuerKey", keyID)
	}

	outRev, err = insertKeyRevocationTx(ctx, tx, newWorkloadID("wkr_"), providerID, keyID, thumb, reason, actor, retainDuration)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, err
	}

	newRev := outIssuer.ObjectRevision + 1
	newETag := fmt.Sprintf("v%d", newRev)
	if err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET object_revision = $1, etag = $2, updated_at = now()
 WHERE id = $3
RETURNING updated_at`, newRev, newETag, providerID).Scan(&outIssuer.UpdatedAt); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, wrapPgErr(err, "ExternalIssuer", providerID)
	}
	outIssuer.ObjectRevision = newRev
	outIssuer.ETag = newETag

	if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationKeyRevoked, accountID, keyID, newRev); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, err
	}
	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.workload_federation.key_revoked",
		TenantAccountID: accountID,
		Payload: map[string]any{
			"actor":             actor,
			"provider_id":       providerID,
			"key_id":            keyID,
			"thumbprint_sha256": thumb,
			"reason":            reason,
			"object_revision":   newRev,
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.KeyRevocation{}, err
	}
	return outIssuer, outRev, nil
}

// DisableIssuerWithETag atomically disables an account's external issuer under
// ETag CAS and writes both audit_outbox and FEDERATION_PROVIDER_DISABLED.
func (r *WorkloadFederationRepo) DisableIssuerWithETag(
	ctx context.Context,
	providerID, accountID, expectedETag, actor string,
) (workloadfed.ExternalIssuer, error) {
	var out workloadfed.ExternalIssuer
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		out, txErr = disableIssuerWithETagTx(ctx, tx, providerID, accountID, expectedETag, actor, false)
		return txErr
	})
	return out, err
}

func disableIssuerWithETagTx(
	ctx context.Context,
	tx pgx.Tx,
	providerID, accountID, expectedETag, actor string,
	fromLegacyAccountAPI bool,
) (workloadfed.ExternalIssuer, error) {
	if providerID == "" || accountID == "" || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrInvalidArgument
	}
	var out workloadfed.ExternalIssuer
	var purposeStr, profStr, stateStr string
	err := tx.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer, COALESCE(profile, ''), COALESCE(assertion_audience, ''), state,
       not_after, etag, object_revision, config_revision, trust_epoch, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR UPDATE`, providerID, accountID).Scan(
		&out.ID, &out.AccountID, &out.Name, &purposeStr, &out.Issuer,
		&profStr, &out.AssertionAudience, &stateStr, &out.NotAfter,
		&out.ETag, &out.ObjectRevision, &out.ConfigRevision, &out.TrustEpoch,
		&out.DisabledAt, &out.RetiredAt, &out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "ExternalIssuer", providerID)
	}
	out.Purpose = workloadfed.Purpose(purposeStr)
	if fromLegacyAccountAPI && out.Purpose != workloadfed.PurposeWorkload {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrPurposeMismatch
	}
	out.Profile = workloadfed.Profile(profStr)
	out.State = workloadfed.IssuerState(stateStr)
	if expectedETag != "" && out.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrETagMismatch
	}
	if out.State == workloadfed.IssuerStateRetired {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrChainInactive
	}

	newRev := out.ObjectRevision + 1
	newETag := fmt.Sprintf("v%d", newRev)
	newEpoch := out.TrustEpoch
	if out.Purpose == workloadfed.PurposeHumanLogin {
		newEpoch++
	}
	if err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET state = 'DISABLED',
       disabled_at = COALESCE(disabled_at, now()),
       object_revision = $1,
       etag = $2,
       trust_epoch = $3,
       updated_at = now()
 WHERE id = $4
RETURNING disabled_at, updated_at`, newRev, newETag, newEpoch, providerID).Scan(&out.DisabledAt, &out.UpdatedAt); err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "ExternalIssuer", providerID)
	}
	out.State = workloadfed.IssuerStateDisabled
	out.ObjectRevision = newRev
	out.ETag = newETag
	out.TrustEpoch = newEpoch

	if out.Purpose == workloadfed.PurposeWorkload {
		if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationProviderDisabled, accountID, providerID, newRev); err != nil {
			return workloadfed.ExternalIssuer{}, err
		}
	}
	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.workload_federation.issuer_disabled",
		TenantAccountID: accountID,
		Payload: map[string]any{
			"actor":           actor,
			"purpose":         string(out.Purpose),
			"provider_id":     providerID,
			"object_revision": newRev,
			"trust_epoch":     newEpoch,
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	return out, nil
}

// RetireIssuerWithETag transitions a DISABLED external issuer with zero active
// subject bindings into terminal RETIRED state under ETag CAS.
func (r *WorkloadFederationRepo) RetireIssuerWithETag(
	ctx context.Context,
	providerID, accountID, expectedETag, actor string,
) (workloadfed.ExternalIssuer, error) {
	var out workloadfed.ExternalIssuer
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		out, txErr = retireIssuerWithETagTx(ctx, tx, providerID, accountID, expectedETag, actor, false)
		return txErr
	})
	return out, err
}

func retireIssuerWithETagTx(
	ctx context.Context,
	tx pgx.Tx,
	providerID, accountID, expectedETag, actor string,
	fromLegacyAccountAPI bool,
) (workloadfed.ExternalIssuer, error) {
	if providerID == "" || accountID == "" || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrInvalidArgument
	}
	var out workloadfed.ExternalIssuer
	var purposeStr, profStr, stateStr string
	err := tx.QueryRow(ctx, `
SELECT id, account_id, name, purpose, issuer, COALESCE(profile, ''), COALESCE(assertion_audience, ''), state,
       not_after, etag, object_revision, config_revision, trust_epoch, disabled_at, retired_at, created_at, updated_at
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR UPDATE`, providerID, accountID).Scan(
		&out.ID, &out.AccountID, &out.Name, &purposeStr, &out.Issuer,
		&profStr, &out.AssertionAudience, &stateStr, &out.NotAfter,
		&out.ETag, &out.ObjectRevision, &out.ConfigRevision, &out.TrustEpoch,
		&out.DisabledAt, &out.RetiredAt, &out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "ExternalIssuer", providerID)
	}
	out.Purpose = workloadfed.Purpose(purposeStr)
	if fromLegacyAccountAPI && out.Purpose != workloadfed.PurposeWorkload {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrPurposeMismatch
	}
	out.Profile = workloadfed.Profile(profStr)
	out.State = workloadfed.IssuerState(stateStr)
	if expectedETag != "" && out.ETag != expectedETag {
		return workloadfed.ExternalIssuer{}, workloadfed.ErrETagMismatch
	}
	switch out.Purpose {
	case workloadfed.PurposeWorkload:
		if out.State != workloadfed.IssuerStateDisabled {
			return workloadfed.ExternalIssuer{}, workloadfed.ErrRetirePrecondition
		}
		var hasBindings bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM kaname.federated_subject_bindings
     WHERE provider_id = $1
)`, providerID).Scan(&hasBindings); err != nil {
			return workloadfed.ExternalIssuer{}, wrapPgErr(err, "FederatedSubjectBinding", providerID)
		}
		if hasBindings {
			return workloadfed.ExternalIssuer{}, workloadfed.ErrRetirePrecondition
		}
	case workloadfed.PurposeHumanLogin:
		if out.State != workloadfed.IssuerStateDisabled && out.State != workloadfed.IssuerStateDraft {
			return workloadfed.ExternalIssuer{}, workloadfed.ErrRetirePrecondition
		}
	default:
		return workloadfed.ExternalIssuer{}, workloadfed.ErrPurposeMismatch
	}

	newRev := out.ObjectRevision + 1
	newETag := fmt.Sprintf("v%d", newRev)
	if err := tx.QueryRow(ctx, `
UPDATE kaname.external_issuers
   SET state = 'RETIRED',
       retired_at = now(),
       object_revision = $1,
       etag = $2,
       updated_at = now()
 WHERE id = $3
RETURNING retired_at, updated_at`, newRev, newETag, providerID).Scan(&out.RetiredAt, &out.UpdatedAt); err != nil {
		return workloadfed.ExternalIssuer{}, wrapPgErr(err, "ExternalIssuer", providerID)
	}
	out.State = workloadfed.IssuerStateRetired
	out.ObjectRevision = newRev
	out.ETag = newETag

	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.workload_federation.issuer_retired",
		TenantAccountID: accountID,
		Payload: map[string]any{
			"actor":           actor,
			"purpose":         string(out.Purpose),
			"provider_id":     providerID,
			"object_revision": newRev,
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, err
	}
	return out, nil
}

// GetSubjectBindingsBySA returns all active PROVIDER_REF subject bindings for
// a ServiceAccount indexed by credential_id (used to enrich SAKey.List).
func (r *WorkloadFederationRepo) GetSubjectBindingsBySA(
	ctx context.Context,
	svaID domain.ServiceAccountID,
) (map[string]workloadfed.SubjectBinding, error) {
	if svaID == "" {
		return nil, workloadfed.ErrInvalidArgument
	}
	rows, err := r.pool.Query(ctx, `
SELECT credential_id, provider_id, policy_version, policy_digest, account_id,
       sva_id, subject, profile_constraints, not_after, object_revision, created_at
  FROM kaname.federated_subject_bindings
 WHERE sva_id = $1`, string(svaID))
	if err != nil {
		return nil, wrapPgErr(err, "FederatedSubjectBinding", string(svaID))
	}
	defer rows.Close()

	out := make(map[string]workloadfed.SubjectBinding)
	for rows.Next() {
		var b workloadfed.SubjectBinding
		var rawConstraints []byte
		if err := rows.Scan(
			&b.CredentialID, &b.ProviderID, &b.PolicyVersion, &b.PolicyDigest,
			&b.AccountID, &b.SvaID, &b.Subject, &rawConstraints,
			&b.NotAfter, &b.ObjectRevision, &b.CreatedAt,
		); err != nil {
			return nil, wrapPgErr(err, "FederatedSubjectBinding", string(svaID))
		}
		if len(rawConstraints) > 0 {
			_ = json.Unmarshal(rawConstraints, &b.ProfileConstraints)
		}
		out[b.CredentialID] = b
	}
	return out, rows.Err()
}

// IsProviderRefCredential reports whether (svaID, credentialID) is a
// FEDERATED PROVIDER_REF credential.
func (r *WorkloadFederationRepo) IsProviderRefCredential(
	ctx context.Context,
	svaID domain.ServiceAccountID,
	credentialID domain.SAOAuthClientID,
) (bool, error) {
	var ok bool
	err := r.pool.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM kaname.service_account_oauth_clients
     WHERE id = $1 AND sva_id = $2
       AND credential_kind = 'FEDERATED'
       AND trust_format = 'PROVIDER_REF'
)`, string(credentialID), string(svaID)).Scan(&ok)
	if err != nil {
		return false, wrapPgErr(err, "SAOAuthClient", string(credentialID))
	}
	return ok, nil
}
