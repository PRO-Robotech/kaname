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
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// WorkloadFederationRepo persists and verifies R4 workload federation trust
// state (external issuers, immutable policies, local JWKS snapshots, emergency
// key revocations, PROVIDER_REF bindings, reassignment fences, and versioned
// invalidation events) on primary PostgreSQL (ADR-0003).
//
// Lock order for primary confirmation and the binding rows it shares with writers:
//
//	accounts -> external_issuers -> external_issuer_policies -> external_issuer_keys /
//	external_issuer_key_revocations -> service_accounts ->
//	service_account_oauth_clients -> federated_subject_bindings /
//	federation_subject_fences
type WorkloadFederationRepo struct {
	pool                 *pgxpool.Pool
	registrationDisabled bool
}

// NewWorkloadFederationRepo constructs the primary PostgreSQL R4 repository.
func NewWorkloadFederationRepo(pool *pgxpool.Pool) *WorkloadFederationRepo {
	return &WorkloadFederationRepo{pool: pool}
}

// WithRegistrationDisabled configures the shared administrative command path.
func (r WorkloadFederationRepo) WithRegistrationDisabled(disabled bool) *WorkloadFederationRepo {
	r.registrationDisabled = disabled
	return &r
}

// CreateIssuerWithPolicy atomically registers an account-scoped external issuer,
// its immutable policy version 1, and the mandatory compliance audit event.
func (r *WorkloadFederationRepo) CreateIssuerWithPolicy(
	ctx context.Context,
	issuer workloadfed.ExternalIssuer,
	policy workloadfed.IssuerPolicy,
	actor string,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	var outIssuer workloadfed.ExternalIssuer
	var outPolicy workloadfed.IssuerPolicy
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		outIssuer, outPolicy, txErr = createIssuerWithPolicyTx(ctx, tx, issuer, policy, actor)
		return txErr
	})
	return outIssuer, outPolicy, err
}

func createIssuerWithPolicyTx(
	ctx context.Context,
	tx pgx.Tx,
	issuer workloadfed.ExternalIssuer,
	policy workloadfed.IssuerPolicy,
	actor string,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	return createIssuerWithPolicyAndKeysTx(ctx, tx, issuer, policy, nil, actor)
}

func canonicalizePinnedKeysForDigest(keys []workloadfed.IssuerKey) ([]workloadfed.PinnedKeyDigestItem, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	resolved := make([]workloadfed.IssuerKey, len(keys))
	for i, k := range keys {
		resolved[i] = k
		if resolved[i].ThumbprintSHA256 == "" && strings.TrimSpace(k.PublicKeyPEM) != "" {
			pub, err := workloadfed.ParsePublicKeyPEM(k.PublicKeyPEM, k.Algorithm)
			if err != nil {
				return nil, err
			}
			thumb, err := workloadfed.JWKThumbprintSHA256(pub)
			if err != nil {
				return nil, err
			}
			resolved[i].ThumbprintSHA256 = thumb
		}
	}
	return workloadfed.PinnedKeyDigestItemsFromKeys(resolved), nil
}

func marshalTransportTrustJSON(t workloadfed.TransportTrust) ([]byte, error) {
	if len(t.Origins) == 0 {
		return []byte(`{}`), nil
	}
	return json.Marshal(t)
}

func unmarshalTransportTrustJSON(raw []byte) workloadfed.TransportTrust {
	if len(raw) == 0 {
		return workloadfed.TransportTrust{}
	}
	var t workloadfed.TransportTrust
	_ = json.Unmarshal(raw, &t)
	return t
}

func createIssuerWithPolicyAndKeysTx(
	ctx context.Context,
	tx pgx.Tx,
	issuer workloadfed.ExternalIssuer,
	policy workloadfed.IssuerPolicy,
	initialKeys []workloadfed.IssuerKey,
	actor string,
) (workloadfed.ExternalIssuer, workloadfed.IssuerPolicy, error) {
	if issuer.Purpose == "" {
		issuer.Purpose = workloadfed.PurposeWorkload
	}
	if issuer.Purpose != workloadfed.PurposeWorkload {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrPurposeMismatch
	}
	if issuer.ID == "" || issuer.AccountID == "" || issuer.Issuer == "" || issuer.AssertionAudience == "" ||
		!issuer.Profile.Valid() || !policy.TrustMode.Valid() || actor == "" {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrInvalidArgument
	}
	if policy.Version == 0 {
		policy.Version = 1
	}
	if policy.ProviderID == "" {
		policy.ProviderID = issuer.ID
	}
	if policy.AccountID == "" {
		policy.AccountID = issuer.AccountID
	}
	if policy.ProviderID != issuer.ID || policy.AccountID != issuer.AccountID {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, workloadfed.ErrAccountMismatch
	}
	if issuer.State == "" {
		issuer.State = workloadfed.IssuerStatePendingKeys
	}
	if issuer.ETag == "" {
		issuer.ETag = "v1"
	}
	if policy.MaxJWTLifetimeSeconds == 0 {
		policy.MaxJWTLifetimeSeconds = int(workloadfed.DefaultMaxJWTLifetime.Seconds())
	}
	if policy.MaxAccessTokenTTLSeconds == 0 {
		policy.MaxAccessTokenTTLSeconds = int(workloadfed.MaxWorkloadAccessTokenTTL.Seconds())
	}
	if policy.VerificationProfileID == "" && issuer.VerificationProfileID != "" {
		policy.VerificationProfileID = issuer.VerificationProfileID
	}
	if issuer.VerificationProfileID == "" && policy.VerificationProfileID != "" {
		issuer.VerificationProfileID = policy.VerificationProfileID
	}
	allowTrust := policy.TrustMode == workloadfed.TrustModeOIDCJWKS
	rawTrust := policy.TransportTrust
	if len(rawTrust.Origins) == 0 && len(issuer.TransportTrust.Origins) > 0 {
		rawTrust = issuer.TransportTrust
	}
	normTrust, err := workloadfed.NormalizeTransportTrust(rawTrust, workloadfed.DiscoveryOriginURL(issuer.Issuer, policy.SourceConfig), allowTrust)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	policy.TransportTrust = normTrust
	issuer.TransportTrust = normTrust

	var pinnedDigest []workloadfed.PinnedKeyDigestItem
	if policy.TrustMode == workloadfed.TrustModePinned {
		pinnedDigest, err = canonicalizePinnedKeysForDigest(initialKeys)
		if err != nil {
			return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
		}
	}
	if policy.Digest == "" {
		d, derr := workloadfed.ComputePolicyDigest(workloadfed.PolicyDigestInput{
			Issuer:                   issuer.Issuer,
			Profile:                  issuer.Profile,
			AssertionAudience:        issuer.AssertionAudience,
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

	srcJSON, err := marshalJSONObject(policy.SourceConfig)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	rulesJSON, err := marshalJSONObject(policy.ClaimRules)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	trustJSON, err := marshalTransportTrustJSON(normTrust)
	if err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}

	var outIssuer workloadfed.ExternalIssuer
	var outPolicy workloadfed.IssuerPolicy
	const insIssuer = `
INSERT INTO kaname.external_issuers (
    id, account_id, name, purpose, issuer, profile, assertion_audience,
    transport_trust, verification_profile_id, state, not_after, etag
) VALUES ($1, $2, $3, 'WORKLOAD', $4, $5, $6, $7::jsonb, $8, $9, $10, $11)
RETURNING id, account_id, name, purpose, issuer, profile, assertion_audience,
          transport_trust, verification_profile_id, state, not_after,
          etag, object_revision, config_revision, trust_epoch,
          disabled_at, retired_at, created_at, updated_at`
	var purposeStr, profStr, stateStr string
	var outTrustRaw []byte
	if err := tx.QueryRow(ctx, insIssuer,
		issuer.ID, issuer.AccountID, issuer.Name, issuer.Issuer, string(issuer.Profile),
		issuer.AssertionAudience, trustJSON, issuer.VerificationProfileID,
		string(issuer.State), issuer.NotAfter, issuer.ETag,
	).Scan(
		&outIssuer.ID, &outIssuer.AccountID, &outIssuer.Name, &purposeStr, &outIssuer.Issuer,
		&profStr, &outIssuer.AssertionAudience, &outTrustRaw, &outIssuer.VerificationProfileID,
		&stateStr, &outIssuer.NotAfter, &outIssuer.ETag, &outIssuer.ObjectRevision,
		&outIssuer.ConfigRevision, &outIssuer.TrustEpoch, &outIssuer.DisabledAt,
		&outIssuer.RetiredAt, &outIssuer.CreatedAt, &outIssuer.UpdatedAt,
	); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuer", issuer.ID)
	}
	outIssuer.Purpose = workloadfed.Purpose(purposeStr)
	outIssuer.Profile = workloadfed.Profile(profStr)
	outIssuer.State = workloadfed.IssuerState(stateStr)
	outIssuer.TransportTrust = unmarshalTransportTrustJSON(outTrustRaw)

	const insPolicy = `
INSERT INTO kaname.external_issuer_policies (
    provider_id, version, account_id, provider_purpose, digest, trust_mode,
    source_config, transport_trust, verification_profile_id, allowed_algorithms,
    max_jwt_lifetime_seconds, max_access_token_ttl_seconds, claim_rules, not_after
) VALUES ($1, $2, $3, 'WORKLOAD', $4, $5, $6::jsonb, $7::jsonb, $8, $9::text[], $10, $11, $12::jsonb, $13)
RETURNING provider_id, version, account_id, digest, trust_mode, allowed_algorithms,
          max_jwt_lifetime_seconds, max_access_token_ttl_seconds, not_after,
          active_generation, created_at`
	var modeStr string
	if err := tx.QueryRow(ctx, insPolicy,
		policy.ProviderID, policy.Version, policy.AccountID, policy.Digest,
		string(policy.TrustMode), srcJSON, trustJSON, policy.VerificationProfileID,
		policy.AllowedAlgorithms, policy.MaxJWTLifetimeSeconds,
		policy.MaxAccessTokenTTLSeconds, rulesJSON, policy.NotAfter,
	).Scan(
		&outPolicy.ProviderID, &outPolicy.Version, &outPolicy.AccountID,
		&outPolicy.Digest, &modeStr, &outPolicy.AllowedAlgorithms,
		&outPolicy.MaxJWTLifetimeSeconds, &outPolicy.MaxAccessTokenTTLSeconds,
		&outPolicy.NotAfter, &outPolicy.ActiveGeneration, &outPolicy.CreatedAt,
	); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, wrapPgErr(err, "ExternalIssuerPolicy", policy.ProviderID)
	}
	outPolicy.TrustMode = workloadfed.TrustMode(modeStr)
	outPolicy.SourceConfig = policy.SourceConfig
	outPolicy.TransportTrust = normTrust
	outPolicy.VerificationProfileID = policy.VerificationProfileID
	outPolicy.ClaimRules = policy.ClaimRules

	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.workload_federation.issuer_created",
		TenantAccountID: outIssuer.AccountID,
		Payload: map[string]any{
			"actor":          actor,
			"purpose":        string(outIssuer.Purpose),
			"provider_id":    outIssuer.ID,
			"policy_version": outPolicy.Version,
			"policy_digest":  outPolicy.Digest,
			"profile":        string(outIssuer.Profile),
			"trust_mode":     string(outPolicy.TrustMode),
		},
	}); err != nil {
		return workloadfed.ExternalIssuer{}, workloadfed.IssuerPolicy{}, err
	}
	return outIssuer, outPolicy, nil
}

// PreparePolicy adds a new immutable policy version to an existing active/pending issuer
// without mutating bindings pinned to previous policy versions.
func (r *WorkloadFederationRepo) PreparePolicy(
	ctx context.Context,
	policy workloadfed.IssuerPolicy,
	actor string,
) (workloadfed.IssuerPolicy, error) {
	if policy.ProviderID == "" || policy.Version < 1 || !policy.TrustMode.Valid() || actor == "" {
		return workloadfed.IssuerPolicy{}, workloadfed.ErrInvalidArgument
	}
	srcJSON, err := marshalJSONObject(policy.SourceConfig)
	if err != nil {
		return workloadfed.IssuerPolicy{}, err
	}
	rulesJSON, err := marshalJSONObject(policy.ClaimRules)
	if err != nil {
		return workloadfed.IssuerPolicy{}, err
	}

	var out workloadfed.IssuerPolicy
	err = pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var accountID, purposeStr, issuerURL, profileStr, assertionAud, stateStr string
		err := tx.QueryRow(ctx, `
SELECT account_id, purpose, issuer, COALESCE(profile, ''), COALESCE(assertion_audience, ''), state
  FROM kaname.external_issuers
 WHERE id = $1
   FOR UPDATE`, policy.ProviderID).Scan(&accountID, &purposeStr, &issuerURL, &profileStr, &assertionAud, &stateStr)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", policy.ProviderID)
		}
		if workloadfed.Purpose(purposeStr) != workloadfed.PurposeWorkload {
			return workloadfed.ErrPurposeMismatch
		}
		if stateStr == string(workloadfed.IssuerStateDisabled) || stateStr == string(workloadfed.IssuerStateRetired) {
			return workloadfed.ErrChainInactive
		}
		if policy.AccountID != "" && policy.AccountID != accountID {
			return workloadfed.ErrAccountMismatch
		}
		policy.AccountID = accountID
		if policy.MaxJWTLifetimeSeconds == 0 {
			policy.MaxJWTLifetimeSeconds = int(workloadfed.DefaultMaxJWTLifetime.Seconds())
		}
		if policy.MaxAccessTokenTTLSeconds == 0 {
			policy.MaxAccessTokenTTLSeconds = int(workloadfed.MaxWorkloadAccessTokenTTL.Seconds())
		}
		allowTrust := policy.TrustMode == workloadfed.TrustModeOIDCJWKS
		normTrust, terr := workloadfed.NormalizeTransportTrust(policy.TransportTrust, workloadfed.DiscoveryOriginURL(issuerURL, policy.SourceConfig), allowTrust)
		if terr != nil {
			return terr
		}
		policy.TransportTrust = normTrust
		trustJSON, tjErr := marshalTransportTrustJSON(normTrust)
		if tjErr != nil {
			return tjErr
		}
		if policy.Digest == "" {
			d, derr := workloadfed.ComputePolicyDigest(workloadfed.PolicyDigestInput{
				Issuer:                   issuerURL,
				Profile:                  workloadfed.Profile(profileStr),
				AssertionAudience:        assertionAud,
				TrustMode:                policy.TrustMode,
				SourceConfig:             policy.SourceConfig,
				TransportTrust:           normTrust.DigestItems(),
				VerificationProfileID:    policy.VerificationProfileID,
				AllowedAlgorithms:        policy.AllowedAlgorithms,
				MaxJWTLifetimeSeconds:    policy.MaxJWTLifetimeSeconds,
				MaxAccessTokenTTLSeconds: policy.MaxAccessTokenTTLSeconds,
				ClaimRules:               policy.ClaimRules,
				NotAfter:                 policy.NotAfter,
			})
			if derr != nil {
				return derr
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
			&out.ProviderID, &out.Version, &out.AccountID, &out.Digest, &modeStr,
			&out.AllowedAlgorithms, &out.MaxJWTLifetimeSeconds,
			&out.MaxAccessTokenTTLSeconds, &out.NotAfter, &out.ActiveGeneration, &out.CreatedAt,
		); err != nil {
			return wrapPgErr(err, "ExternalIssuerPolicy", policy.ProviderID)
		}
		out.TrustMode = workloadfed.TrustMode(modeStr)
		out.SourceConfig = policy.SourceConfig
		out.TransportTrust = normTrust
		out.VerificationProfileID = policy.VerificationProfileID
		out.ClaimRules = policy.ClaimRules

		return insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.policy_prepared",
			TenantAccountID: out.AccountID,
			Payload: map[string]any{
				"actor":          actor,
				"provider_id":    out.ProviderID,
				"policy_version": out.Version,
				"policy_digest":  out.Digest,
				"trust_mode":     string(out.TrustMode),
			},
		})
	})
	return out, err
}

// PublishKeysetInput defines an atomic local JWKS snapshot publication for a policy version.
type PublishKeysetInput struct {
	ProviderID         string
	PolicyVersion      int64
	ExpectedGeneration int64
	Keys               []workloadfed.IssuerKey
	FreshnessWindow    time.Duration // zero for PINNED
	Actor              string
}

// PublishKeysetSnapshot atomically validates and activates a new keyset generation
// for a policy version (CAS on ExpectedGeneration, rejects emergency-revoked key
// material even under a new kid, rejects kid material conflicts, transitions
// PENDING_KEYS -> ACTIVE, and emits audit + FEDERATION_KEYSET_PUBLISHED).
func (r *WorkloadFederationRepo) PublishKeysetSnapshot(
	ctx context.Context,
	in PublishKeysetInput,
) (workloadfed.KeysetSnapshot, error) {
	snap, _, err := r.PublishKeysetSnapshotIdempotent(ctx, in)
	return snap, err
}

// PublishKeysetSnapshotIdempotent behaves like PublishKeysetSnapshot and
// additionally reports idempotentReplay=true when the exact (expected+1, checksum)
// generation was already committed (returning the original snapshot without
// extending stale_after).
func (r *WorkloadFederationRepo) PublishKeysetSnapshotIdempotent(
	ctx context.Context,
	in PublishKeysetInput,
) (workloadfed.KeysetSnapshot, bool, error) {
	var out workloadfed.KeysetSnapshot
	var idempotentReplay bool
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		out, idempotentReplay, txErr = publishKeysetSnapshotTx(ctx, tx, in)
		return txErr
	})
	return out, idempotentReplay, err
}

func publishKeysetSnapshotTx(
	ctx context.Context,
	tx pgx.Tx,
	in PublishKeysetInput,
) (workloadfed.KeysetSnapshot, bool, error) {
	if in.ProviderID == "" || in.PolicyVersion < 1 || len(in.Keys) == 0 ||
		len(in.Keys) > workloadfed.MaxKeysPerSnapshot || in.Actor == "" {
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrInvalidArgument
	}

	normalized := make([]workloadfed.IssuerKey, 0, len(in.Keys))
	for _, k := range in.Keys {
		pub, err := workloadfed.ParsePublicKeyPEM(k.PublicKeyPEM, k.Algorithm)
		if err != nil {
			return workloadfed.KeysetSnapshot{}, false, err
		}
		thumb, err := workloadfed.JWKThumbprintSHA256(pub)
		if err != nil {
			return workloadfed.KeysetSnapshot{}, false, err
		}
		if k.ThumbprintSHA256 != "" && k.ThumbprintSHA256 != thumb {
			return workloadfed.KeysetSnapshot{}, false, fmt.Errorf("%w: thumbprint mismatch for kid %q", workloadfed.ErrInvalidArgument, k.KID)
		}
		k.ProviderID = in.ProviderID
		k.ThumbprintSHA256 = thumb
		normalized = append(normalized, k)
	}
	checksum, err := workloadfed.ComputeSnapshotChecksum(normalized)
	if err != nil {
		return workloadfed.KeysetSnapshot{}, false, err
	}

	// Canonical lock order step 1: external_issuers.
	var accountID, purposeStr, stateStr string
	var objRev int64
	err = tx.QueryRow(ctx, `
SELECT account_id, purpose, state, object_revision
  FROM kaname.external_issuers
 WHERE id = $1
   FOR UPDATE`, in.ProviderID).Scan(&accountID, &purposeStr, &stateStr, &objRev)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuer", in.ProviderID)
	}
	if workloadfed.Purpose(purposeStr) != workloadfed.PurposeWorkload {
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrPurposeMismatch
	}
	if stateStr == string(workloadfed.IssuerStateDisabled) || stateStr == string(workloadfed.IssuerStateRetired) {
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrChainInactive
	}

	// Canonical lock order step 2: external_issuer_policies.
	var activeGen int64
	var trustMode string
	var allowedAlgs []string
	err = tx.QueryRow(ctx, `
SELECT active_generation, trust_mode, allowed_algorithms
  FROM kaname.external_issuer_policies
 WHERE provider_id = $1 AND version = $2
   FOR UPDATE`, in.ProviderID, in.PolicyVersion).Scan(&activeGen, &trustMode, &allowedAlgs)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerPolicy", in.ProviderID)
	}

	nextGen := in.ExpectedGeneration + 1
	if activeGen != in.ExpectedGeneration {
		// Idempotent replay of the exact already-published generation + checksum.
		if activeGen == nextGen {
			var existingChecksum string
			var confirmedAt, createdAt time.Time
			var staleAfter *time.Time
			qerr := tx.QueryRow(ctx, `
SELECT checksum_sha256, confirmed_at, stale_after, created_at
  FROM kaname.external_issuer_keyset_snapshots
 WHERE provider_id = $1 AND policy_version = $2 AND generation = $3`,
				in.ProviderID, in.PolicyVersion, nextGen).Scan(&existingChecksum, &confirmedAt, &staleAfter, &createdAt)
			if qerr == nil && existingChecksum == checksum {
				return workloadfed.KeysetSnapshot{
					ProviderID:     in.ProviderID,
					PolicyVersion:  in.PolicyVersion,
					Generation:     nextGen,
					ChecksumSHA256: existingChecksum,
					ConfirmedAt:    confirmedAt,
					StaleAfter:     staleAfter,
					Keys:           normalized,
					CreatedAt:      createdAt,
				}, true, nil
			}
		}
		return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrGenerationConflict
	}

	// Canonical lock order step 3: external_issuer_keys / key_revocations.
	allowedSet := make(map[string]bool, len(allowedAlgs))
	for _, a := range allowedAlgs {
		allowedSet[a] = true
	}
	for i := range normalized {
		k := &normalized[i]
		if !allowedSet[k.Algorithm] {
			return workloadfed.KeysetSnapshot{}, false, fmt.Errorf("%w: algorithm %q not allowed by policy", workloadfed.ErrInvalidArgument, k.Algorithm)
		}
		var revoked bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM kaname.external_issuer_key_revocations
     WHERE provider_id = $1 AND (key_id = $2 OR thumbprint_sha256 = $3)
)`, in.ProviderID, k.ID, k.ThumbprintSHA256).Scan(&revoked); err != nil {
			return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerKeyRevocation", in.ProviderID)
		}
		if revoked {
			return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrKeyMaterialRevoked
		}

		var existingID, existingThumb, existingAlg string
		qerr := tx.QueryRow(ctx, `
SELECT id, thumbprint_sha256, algorithm
  FROM kaname.external_issuer_keys
 WHERE provider_id = $1 AND kid = $2
   FOR UPDATE`, in.ProviderID, k.KID).Scan(&existingID, &existingThumb, &existingAlg)
		switch {
		case errors.Is(qerr, pgx.ErrNoRows):
			if k.ID == "" {
				k.ID = newWorkloadID("wik_")
			}
			if _, err := tx.Exec(ctx, `
INSERT INTO kaname.external_issuer_keys (
    id, provider_id, kid, thumbprint_sha256, algorithm, public_key_pem, not_before, not_after
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				k.ID, in.ProviderID, k.KID, k.ThumbprintSHA256, k.Algorithm,
				k.PublicKeyPEM, k.NotBefore, k.NotAfter); err != nil {
				return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerKey", k.ID)
			}
		case qerr == nil:
			if existingThumb != k.ThumbprintSHA256 || existingAlg != k.Algorithm {
				return workloadfed.KeysetSnapshot{}, false, workloadfed.ErrKeyMaterialConflict
			}
			k.ID = existingID
		default:
			return workloadfed.KeysetSnapshot{}, false, wrapPgErr(qerr, "ExternalIssuerKey", k.KID)
		}
	}

	var dbNow time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&dbNow); err != nil {
		return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerKeysetSnapshot", in.ProviderID)
	}
	var staleAfter *time.Time
	if trustMode != string(workloadfed.TrustModePinned) {
		window := in.FreshnessWindow
		if window <= 0 {
			window = workloadfed.DefaultSnapshotFreshness
		}
		t := dbNow.UTC().Add(window)
		staleAfter = &t
	}

	var createdAt time.Time
	if err := tx.QueryRow(ctx, `
INSERT INTO kaname.external_issuer_keyset_snapshots (
    provider_id, policy_version, generation, checksum_sha256, confirmed_at, stale_after
) VALUES ($1, $2, $3, $4, $5, $6)
RETURNING created_at`,
		in.ProviderID, in.PolicyVersion, nextGen, checksum, dbNow.UTC(), staleAfter,
	).Scan(&createdAt); err != nil {
		return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerKeysetSnapshot", in.ProviderID)
	}

	for _, k := range normalized {
		if _, err := tx.Exec(ctx, `
INSERT INTO kaname.external_issuer_keyset_snapshot_keys (
    provider_id, policy_version, generation, key_id
) VALUES ($1, $2, $3, $4)`,
			in.ProviderID, in.PolicyVersion, nextGen, k.ID); err != nil {
			return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerKeysetSnapshotKey", k.ID)
		}
	}

	if _, err := tx.Exec(ctx, `
UPDATE kaname.external_issuer_policies
   SET active_generation = $1
 WHERE provider_id = $2 AND version = $3`, nextGen, in.ProviderID, in.PolicyVersion); err != nil {
		return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuerPolicy", in.ProviderID)
	}

	newRev := objRev + 1
	if _, err := tx.Exec(ctx, `
UPDATE kaname.external_issuers
   SET state = CASE WHEN state = 'PENDING_KEYS' THEN 'ACTIVE' ELSE state END,
       object_revision = $1,
       updated_at = now()
 WHERE id = $2`, newRev, in.ProviderID); err != nil {
		return workloadfed.KeysetSnapshot{}, false, wrapPgErr(err, "ExternalIssuer", in.ProviderID)
	}

	if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationKeysetPublished, accountID, in.ProviderID, newRev); err != nil {
		return workloadfed.KeysetSnapshot{}, false, err
	}
	if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
		EventType:       "iam.workload_federation.keyset_published",
		TenantAccountID: accountID,
		Payload: map[string]any{
			"actor":             in.Actor,
			"provider_id":       in.ProviderID,
			"policy_version":    in.PolicyVersion,
			"keyset_generation": nextGen,
			"checksum_sha256":   checksum,
			"key_count":         len(normalized),
		},
	}); err != nil {
		return workloadfed.KeysetSnapshot{}, false, err
	}

	return workloadfed.KeysetSnapshot{
		ProviderID:     in.ProviderID,
		PolicyVersion:  in.PolicyVersion,
		Generation:     nextGen,
		ChecksumSHA256: checksum,
		ConfirmedAt:    dbNow.UTC(),
		StaleAfter:     staleAfter,
		Keys:           normalized,
		CreatedAt:      createdAt,
	}, false, nil
}

// IssueProviderRefBindingInput aliases workloadfed.IssueProviderRefBindingInput.
type IssueProviderRefBindingInput = workloadfed.IssueProviderRefBindingInput

// IssueProviderRefBinding atomically creates (or replaces via ReplacesKeyID) a
// FEDERATED PROVIDER_REF credential and its federated_subject_bindings row,
// preserving tenant boundaries and emitting mandatory audit events.
func (r *WorkloadFederationRepo) IssueProviderRefBinding(
	ctx context.Context,
	in IssueProviderRefBindingInput,
) (workloadfed.SubjectBinding, error) {
	if in.CredentialID == "" || in.SvaID == "" || in.CreatedByUserID == "" ||
		in.ProviderID == "" || in.PolicyVersion < 1 || in.PolicyDigest == "" ||
		in.Subject == "" || len(in.DeclaredAudiences) == 0 || in.Actor == "" {
		return workloadfed.SubjectBinding{}, workloadfed.ErrInvalidArgument
	}

	constraintsJSON, err := json.Marshal(in.Constraints)
	if err != nil {
		return workloadfed.SubjectBinding{}, err
	}

	labels, err := marshalLabels(in.Labels)
	if err != nil {
		return workloadfed.SubjectBinding{}, err
	}

	var out workloadfed.SubjectBinding
	err = r.withProviderBinding(ctx, string(in.ReplacesKeyID), string(in.SvaID), func(tx pgx.Tx) error {
		if in.ReplacesKeyID != "" {
			if err := lockFederatedCredentialWriteTable(ctx, tx, string(in.ReplacesKeyID)); err != nil {
				return err
			}
		}
		// Canonical lock order: external_issuers -> external_issuer_policies -> service_accounts -> service_account_oauth_clients -> federated_subject_bindings.
		var issuerAccount, issuerPurpose, issuerState, profileStr string
		var issuerNotAfter *time.Time
		err := tx.QueryRow(ctx, `
SELECT account_id, purpose, state, COALESCE(profile, ''), not_after
  FROM kaname.external_issuers
 WHERE id = $1
   FOR KEY SHARE`, in.ProviderID).Scan(&issuerAccount, &issuerPurpose, &issuerState, &profileStr, &issuerNotAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", in.ProviderID)
		}
		if workloadfed.Purpose(issuerPurpose) != workloadfed.PurposeWorkload {
			return workloadfed.ErrPurposeMismatch
		}
		var dbNow time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
			return wrapPgErr(err, "ExternalIssuer", in.ProviderID)
		}
		if issuerState != string(workloadfed.IssuerStateActive) || (issuerNotAfter != nil && !dbNow.Before(*issuerNotAfter)) {
			return workloadfed.ErrChainInactive
		}
		if err := in.Constraints.ValidateForProfile(workloadfed.Profile(profileStr)); err != nil {
			return err
		}

		var policyDigest string
		var activeGen int64
		var policyNotAfter *time.Time
		err = tx.QueryRow(ctx, `
SELECT digest, active_generation, not_after
  FROM kaname.external_issuer_policies
 WHERE provider_id = $1 AND version = $2 AND account_id = $3
   FOR KEY SHARE`, in.ProviderID, in.PolicyVersion, issuerAccount).Scan(&policyDigest, &activeGen, &policyNotAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerPolicy", in.ProviderID)
		}
		if policyDigest != in.PolicyDigest {
			return workloadfed.ErrPolicyDigestMismatch
		}
		if activeGen < 1 || (policyNotAfter != nil && !dbNow.Before(*policyNotAfter)) {
			return workloadfed.ErrChainInactive
		}
		var hasSnapshot bool
		err = tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1
      FROM kaname.external_issuer_keyset_snapshots s
     WHERE s.provider_id = $1
       AND s.policy_version = $2
       AND s.generation = $3
       AND (s.stale_after IS NULL OR s.stale_after > clock_timestamp())
)`, in.ProviderID, in.PolicyVersion, activeGen).Scan(&hasSnapshot)
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerKeysetSnapshot", in.ProviderID)
		}
		if !hasSnapshot {
			return workloadfed.ErrChainInactive
		}

		var saAccount string
		var saEnabled bool
		err = tx.QueryRow(ctx, `
SELECT account_id, enabled
  FROM kaname.service_accounts
 WHERE id = $1
   FOR SHARE`, string(in.SvaID)).Scan(&saAccount, &saEnabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownBinding
		}
		if err != nil {
			return wrapPgErr(err, "ServiceAccount", string(in.SvaID))
		}
		if saAccount != issuerAccount {
			return workloadfed.ErrAccountMismatch
		}
		if !saEnabled {
			return workloadfed.ErrChainInactive
		}

		var nextRev int64 = 1
		if in.ReplacesKeyID != "" {
			if err := lockProviderRefCredentialForDelete(ctx, tx, in.SvaID, in.ReplacesKeyID); err != nil {
				if !errors.Is(err, workloadfed.ErrUnknownBinding) {
					return err
				}
				// Preserve the replacement mismatch for a binding on another
				// service account without locking that account's credential.
				var bindingExists bool
				if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT FROM kaname.federated_subject_bindings WHERE credential_id = $1)`,
					string(in.ReplacesKeyID)).Scan(&bindingExists); err != nil {
					return wrapPgErr(err, "FederatedSubjectBinding", string(in.ReplacesKeyID))
				}
				if bindingExists {
					return workloadfed.ErrReplacementMismatch
				}
				return workloadfed.ErrUnknownBinding
			}
			var oldProvider, oldSva, oldSub string
			var oldRev int64
			err := tx.QueryRow(ctx, `
SELECT provider_id, sva_id, subject, object_revision
  FROM kaname.federated_subject_bindings
 WHERE credential_id = $1
   FOR UPDATE NOWAIT`, string(in.ReplacesKeyID)).Scan(&oldProvider, &oldSva, &oldSub, &oldRev)
			if errors.Is(err, pgx.ErrNoRows) {
				return workloadfed.ErrUnknownBinding
			}
			if err != nil {
				return providerBindingLockError(err, string(in.ReplacesKeyID))
			}
			if oldProvider != in.ProviderID || oldSva != string(in.SvaID) || oldSub != in.Subject {
				return workloadfed.ErrReplacementMismatch
			}
			nextRev = oldRev + 1
		}

		// KEY SHARE keeps the parents present but does not freeze their
		// non-key fields. Recheck this exact generation and all five deadlines
		// with the database clock. NULL deadlines are unbounded.
		checkCurrent := func() error {
			var live bool
			err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM kaname.external_issuers i
      JOIN kaname.external_issuer_policies p ON p.provider_id = i.id AND p.account_id = i.account_id
      JOIN kaname.external_issuer_keyset_snapshots s
        ON s.provider_id = p.provider_id AND s.policy_version = p.version AND s.generation = p.active_generation
     WHERE i.id = $1 AND p.version = $2 AND p.active_generation = $3
       AND i.account_id = $4 AND i.purpose = $5 AND i.state = $6 AND p.digest = $7
       AND COALESCE(LEAST(i.not_after, p.not_after, s.stale_after,
                          $8::timestamptz, $9::timestamptz) > clock_timestamp(), true)
)`, in.ProviderID, in.PolicyVersion, activeGen, issuerAccount, issuerPurpose, issuerState,
				policyDigest, in.ExpiresAt, in.NotAfter).Scan(&live)
			if err != nil {
				return wrapPgErr(err, "ExternalIssuerKeysetSnapshot", in.ProviderID)
			}
			if !live {
				return workloadfed.ErrChainInactive
			}
			return nil
		}
		if err := checkCurrent(); err != nil {
			return err
		}

		if in.ReplacesKeyID != "" {
			if _, err := tx.Exec(ctx, `
DELETE FROM kaname.service_account_oauth_clients
 WHERE id = $1 AND sva_id = $2`, string(in.ReplacesKeyID), string(in.SvaID)); err != nil {
				return wrapPgErr(err, "SAOAuthClient", string(in.ReplacesKeyID))
			}
			if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationBindingRevoked, issuerAccount, string(in.ReplacesKeyID), nextRev); err != nil {
				return err
			}
		}

		saved, err := scanSAOAuthClient(tx.QueryRow(ctx, `
INSERT INTO kaname.service_account_oauth_clients (
    id, sva_id, description, created_by_user_id, expires_at,
    public_key_pem, key_algorithm, trusted_subjects, name, labels,
    declared_audiences, credential_kind, secret_hash, trust_format
) VALUES (
    $1, $2, $3, $4, $5,
    '', '', '[]'::jsonb, $6, $8::jsonb,
    $7::text[], 'FEDERATED', '\x'::bytea, 'PROVIDER_REF'
) RETURNING `+socCols,
			string(in.CredentialID), string(in.SvaID), in.Description,
			string(in.CreatedByUserID), in.ExpiresAt, in.Name,
			declaredAudiencesParam(in.DeclaredAudiences), labels))
		if err != nil {
			return wrapPgErr(err, "SAOAuthClient", string(in.CredentialID))
		}

		var createdAt time.Time
		err = tx.QueryRow(ctx, `
INSERT INTO kaname.federated_subject_bindings (
    credential_id, provider_id, policy_version, policy_digest, account_id, sva_id,
    subject, profile_constraints, not_after, object_revision
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10)
RETURNING created_at`,
			string(in.CredentialID), in.ProviderID, in.PolicyVersion, in.PolicyDigest,
			issuerAccount, string(in.SvaID), in.Subject, string(constraintsJSON),
			in.NotAfter, nextRev,
		).Scan(&createdAt)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "federated_subject_bindings_provider_subject_uq" {
				return workloadfed.ErrBindingAlreadyExists
			}
			return wrapPgErr(err, "FederatedSubjectBinding", string(in.CredentialID))
		}

		if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.binding_issued",
			TenantAccountID: issuerAccount,
			Payload: map[string]any{
				"actor":           in.Actor,
				"credential_id":   string(in.CredentialID),
				"provider_id":     in.ProviderID,
				"policy_version":  in.PolicyVersion,
				"policy_digest":   in.PolicyDigest,
				"sva_id":          string(in.SvaID),
				"subject_hash":    workloadfed.HashSubject(in.ProviderID, in.Subject),
				"replaces_key_id": string(in.ReplacesKeyID),
				"declared_auds":   in.DeclaredAudiences,
				"object_revision": nextRev,
			},
		}); err != nil {
			return err
		}

		// The credential quota trigger and audit may both wait. On expiry,
		// roll back the provisional writes before publishing an issue receipt.
		if err := checkCurrent(); err != nil {
			return err
		}
		out = workloadfed.SubjectBinding{
			CredentialID:       string(in.CredentialID),
			ProviderID:         in.ProviderID,
			PolicyVersion:      in.PolicyVersion,
			PolicyDigest:       in.PolicyDigest,
			AccountID:          issuerAccount,
			SvaID:              string(in.SvaID),
			Subject:            in.Subject,
			ProfileConstraints: in.Constraints,
			NotAfter:           in.NotAfter,
			ObjectRevision:     nextRev,
			CreatedAt:          createdAt,
		}
		return shared.RecordIssue(ctx, tx, saved)
	})
	return out, err
}

// RevokeProviderRefBinding atomically deletes a PROVIDER_REF credential (cascading
// its binding and recording a minted cutoff), writes a DB-clock reassignment fence,
// and emits both audit_outbox and FEDERATION_BINDING_REVOKED invalidation event.
func (r *WorkloadFederationRepo) RevokeProviderRefBinding(
	ctx context.Context,
	svaID domain.ServiceAccountID,
	credentialID domain.SAOAuthClientID,
	actor string,
	fenceRetention time.Duration,
) (workloadfed.SubjectFence, error) {
	if svaID == "" || credentialID == "" || actor == "" {
		return workloadfed.SubjectFence{}, workloadfed.ErrInvalidArgument
	}
	if fenceRetention <= 0 {
		fenceRetention = 24 * time.Hour
	}

	var fence workloadfed.SubjectFence
	err := r.withProviderBinding(ctx, string(credentialID), string(svaID), func(tx pgx.Tx) error {
		// Pin the account and issuer before the credential. Inserting the
		// invalidation and subject fence also checks these foreign keys.
		var providerID, accountID, subject string
		var policyVersion, objRev int64
		err := tx.QueryRow(ctx, `
SELECT a.id, b.provider_id
  FROM kaname.accounts a
  JOIN kaname.federated_subject_bindings b ON b.account_id = a.id
 WHERE b.credential_id = $1 AND b.sva_id = $2
   FOR KEY SHARE OF a`, string(credentialID), string(svaID)).Scan(&accountID, &providerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownBinding
		}
		if err != nil {
			return wrapPgErr(err, "FederatedSubjectBinding", string(credentialID))
		}
		if err := lockFederatedCredentialWriteTable(ctx, tx, string(credentialID)); err != nil {
			return err
		}

		var found int
		err = tx.QueryRow(ctx, `
SELECT 1
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2
   FOR KEY SHARE`, providerID, accountID).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownBinding
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", providerID)
		}

		// Confirmation, deletion and the cascade all take the credential
		// before the binding. Use the same lock mode as the upcoming DELETE.
		if err := lockProviderRefCredentialForDelete(ctx, tx, svaID, credentialID); err != nil {
			return err
		}

		// Recheck the binding under lock after waiting on the parent rows.
		err = tx.QueryRow(ctx, `
SELECT policy_version, subject, object_revision
  FROM kaname.federated_subject_bindings
 WHERE credential_id = $1 AND sva_id = $2
   AND account_id = $3 AND provider_id = $4
   FOR UPDATE NOWAIT`, string(credentialID), string(svaID), accountID, providerID).Scan(&policyVersion, &subject, &objRev)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownBinding
		}
		if err != nil {
			return providerBindingLockError(err, string(credentialID))
		}

		// Delete parent credential (ON DELETE CASCADE removes binding and triggers minted_cutoff_on_client_removal).
		tag, err := tx.Exec(ctx, `
DELETE FROM kaname.service_account_oauth_clients
 WHERE id = $1 AND sva_id = $2`, string(credentialID), string(svaID))
		if err != nil {
			return wrapPgErr(err, "SAOAuthClient", string(credentialID))
		}
		if tag.RowsAffected() == 0 {
			return workloadfed.ErrUnknownBinding
		}

		// Record reassignment fence using authoritative DB now().
		if err := tx.QueryRow(ctx, `
INSERT INTO kaname.federation_subject_fences (
    provider_id, subject, previous_sva_id, min_iat, retain_until, updated_at
) VALUES (
    $1, $2, $3, now(), now() + make_interval(secs => $4), now()
)
ON CONFLICT (provider_id, subject) DO UPDATE
   SET previous_sva_id = EXCLUDED.previous_sva_id,
       min_iat         = GREATEST(kaname.federation_subject_fences.min_iat, EXCLUDED.min_iat),
       retain_until    = GREATEST(kaname.federation_subject_fences.retain_until, EXCLUDED.retain_until),
       updated_at      = now()
RETURNING provider_id, subject, previous_sva_id, min_iat, retain_until, updated_at`,
			providerID, subject, string(svaID), fenceRetention.Seconds(),
		).Scan(&fence.ProviderID, &fence.Subject, &fence.PreviousSvaID, &fence.MinIAT, &fence.RetainUntil, &fence.UpdatedAt); err != nil {
			return wrapPgErr(err, "FederationSubjectFence", providerID)
		}

		nextRev := objRev + 1
		if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationBindingRevoked, accountID, string(credentialID), nextRev); err != nil {
			return err
		}
		if err := insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.binding_revoked",
			TenantAccountID: accountID,
			Payload: map[string]any{
				"actor":           actor,
				"credential_id":   string(credentialID),
				"provider_id":     providerID,
				"policy_version":  policyVersion,
				"sva_id":          string(svaID),
				"subject_hash":    workloadfed.HashSubject(providerID, subject),
				"fence_min_iat":   fence.MinIAT.UTC().Format(time.RFC3339Nano),
				"object_revision": nextRev,
			},
		}); err != nil {
			return err
		}
		reply, err := shared.SAKeyRevocationReceipt(credentialID, fence.UpdatedAt)
		if err != nil {
			return err
		}
		return shared.RecordOperationResult(ctx, tx, nil, reply)
	})
	return fence, err
}

// During a rolling update an older writer may still lock the binding
// before deleting its credential. Never wait for that writer while we
// hold the credential. Only a conflict at this pre-effect row lock is
// eligible for a fresh attempt.
var errProviderBindingBusy = errors.New("provider binding lock is busy")

func providerBindingLockError(err error, id string) error {
	var cause *pgconn.PgError
	if errors.As(err, &cause) && cause.Code == "55P03" {
		return errProviderBindingBusy
	}
	return wrapPgErr(err, "FederatedSubjectBinding", id)
}

func (r *WorkloadFederationRepo) withProviderBinding(ctx context.Context, credentialID, svaID string, apply func(pgx.Tx) error) error {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := r.providerBindingAttempt(ctx, apply)
		// A failed rollback can wrap the original conflict. Only the
		// unwrapped sentinel proves the old attempt released its locks.
		if err != errProviderBindingBusy {
			return err
		}
		if attempt >= authorityEntryAttempts {
			return iamerr.ErrAborted
		}
		// Wait alone in an implicit transaction. Absence after a deletion
		// is a hint only. Repeat every parent, owner and expiry check.
		if _, err := r.pool.Exec(ctx, `
SELECT 1 FROM kaname.federated_subject_bindings
 WHERE credential_id = $1 AND sva_id = $2
   FOR UPDATE`, credentialID, svaID); err != nil {
			return wrapPgErr(err, "FederatedSubjectBinding", credentialID)
		}
	}
}

func (r *WorkloadFederationRepo) providerBindingAttempt(ctx context.Context, apply func(pgx.Tx) error) (err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			err = shared.RollbackOperationAttempt(ctx, tx, err)
		}
	}()
	if err = apply(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

// Reserve the same table lock that UPDATE or DELETE will need. The protected
// issuer of SA keys holds SHARE ROW EXCLUSIVE here before it locks the binding.
// ROW EXCLUSIVE is compatible across exchanges and revocations on different keys.
func lockFederatedCredentialWriteTable(ctx context.Context, tx pgx.Tx, credentialID string) error {
	_, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.service_account_oauth_clients IN ROW EXCLUSIVE MODE`)
	return wrapPgErr(err, "SAOAuthClient", credentialID)
}

func lockProviderRefCredentialForDelete(
	ctx context.Context, tx pgx.Tx, svaID domain.ServiceAccountID, credentialID domain.SAOAuthClientID,
) error {
	var found int
	err := tx.QueryRow(ctx, `
SELECT 1
  FROM kaname.service_account_oauth_clients
 WHERE id = $1 AND sva_id = $2
   AND credential_kind = 'FEDERATED' AND trust_format = 'PROVIDER_REF'
   FOR UPDATE`, string(credentialID), string(svaID)).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ErrUnknownBinding
	}
	return wrapPgErr(err, "SAOAuthClient", string(credentialID))
}

func insertKeyRevocationTx(
	ctx context.Context,
	tx pgx.Tx,
	revocationID, providerID, keyID, thumb, reason, actor string,
	retainDuration time.Duration,
) (workloadfed.KeyRevocation, error) {
	var out workloadfed.KeyRevocation
	err := tx.QueryRow(ctx, `
INSERT INTO kaname.external_issuer_key_revocations (
    id, provider_id, key_id, thumbprint_sha256, reason, revoked_by, revoked_at, retain_until
) VALUES ($1, $2, $3, $4, $5, $6, now(), now() + make_interval(secs => $7))
ON CONFLICT (provider_id, key_id) DO UPDATE
   SET retain_until = GREATEST(kaname.external_issuer_key_revocations.retain_until, EXCLUDED.retain_until)
RETURNING id, provider_id, key_id, thumbprint_sha256, reason, revoked_by, revoked_at, retain_until`,
		revocationID, providerID, keyID, thumb, reason, actor, retainDuration.Seconds(),
	).Scan(&out.ID, &out.ProviderID, &out.KeyID, &out.ThumbprintSHA256, &out.Reason, &out.RevokedBy, &out.RevokedAt, &out.RetainUntil)
	if err != nil {
		return workloadfed.KeyRevocation{}, wrapPgErr(err, "ExternalIssuerKeyRevocation", keyID)
	}
	return out, nil
}

// RevokeIssuerKey records an emergency key revocation by internal key ID and
// RFC 7638 thumbprint across all generations of the provider, atomically writing
// audit_outbox and FEDERATION_KEY_REVOKED.
func (r *WorkloadFederationRepo) RevokeIssuerKey(
	ctx context.Context,
	revocationID, providerID, keyID, reason, actor string,
	retainDuration time.Duration,
) (workloadfed.KeyRevocation, error) {
	if revocationID == "" || providerID == "" || keyID == "" || actor == "" {
		return workloadfed.KeyRevocation{}, workloadfed.ErrInvalidArgument
	}
	if retainDuration <= 0 {
		retainDuration = 24 * time.Hour
	}

	var out workloadfed.KeyRevocation
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Canonical lock order: external_issuers -> external_issuer_keys.
		var accountID, purposeStr string
		var objRev int64
		err := tx.QueryRow(ctx, `
SELECT account_id, purpose, object_revision
  FROM kaname.external_issuers
 WHERE id = $1
   FOR UPDATE`, providerID).Scan(&accountID, &purposeStr, &objRev)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", providerID)
		}
		if workloadfed.Purpose(purposeStr) != workloadfed.PurposeWorkload {
			return workloadfed.ErrPurposeMismatch
		}

		var thumb string
		err = tx.QueryRow(ctx, `
SELECT thumbprint_sha256
  FROM kaname.external_issuer_keys
 WHERE provider_id = $1 AND id = $2
   FOR UPDATE`, providerID, keyID).Scan(&thumb)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownKey
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerKey", keyID)
		}

		out, err = insertKeyRevocationTx(ctx, tx, revocationID, providerID, keyID, thumb, reason, actor, retainDuration)
		if err != nil {
			return err
		}

		newRev := objRev + 1
		if _, err := tx.Exec(ctx, `
UPDATE kaname.external_issuers
   SET object_revision = $1, updated_at = now()
 WHERE id = $2`, newRev, providerID); err != nil {
			return wrapPgErr(err, "ExternalIssuer", providerID)
		}

		if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationKeyRevoked, accountID, keyID, newRev); err != nil {
			return err
		}
		return insertAuditEventTx(ctx, tx, service.AuditEvent{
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
		})
	})
	return out, err
}

// DisableIssuer atomically disables an external issuer across all its policy
// versions and emits audit_outbox + FEDERATION_PROVIDER_DISABLED.
func (r *WorkloadFederationRepo) DisableIssuer(ctx context.Context, providerID, actor string) (int64, error) {
	if providerID == "" || actor == "" {
		return 0, workloadfed.ErrInvalidArgument
	}
	var newRev int64
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var accountID, purposeStr string
		var objRev int64
		err := tx.QueryRow(ctx, `
SELECT account_id, purpose, object_revision
  FROM kaname.external_issuers
 WHERE id = $1
   FOR UPDATE`, providerID).Scan(&accountID, &purposeStr, &objRev)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrUnknownProvider
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", providerID)
		}
		if workloadfed.Purpose(purposeStr) != workloadfed.PurposeWorkload {
			return workloadfed.ErrPurposeMismatch
		}
		newRev = objRev + 1
		if _, err := tx.Exec(ctx, `
UPDATE kaname.external_issuers
   SET state = 'DISABLED',
       disabled_at = COALESCE(disabled_at, now()),
       object_revision = $1,
       updated_at = now()
 WHERE id = $2`, newRev, providerID); err != nil {
			return wrapPgErr(err, "ExternalIssuer", providerID)
		}
		if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationProviderDisabled, accountID, providerID, newRev); err != nil {
			return err
		}
		return insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.issuer_disabled",
			TenantAccountID: accountID,
			Payload: map[string]any{
				"actor":           actor,
				"provider_id":     providerID,
				"object_revision": newRev,
			},
		})
	})
	return newRev, err
}

// ResolveExchangeCandidate resolves the single provider by exact assertion_audience
// and the unique public key by (provider_id, kid) from local storage only.
func (r *WorkloadFederationRepo) ResolveExchangeCandidate(
	ctx context.Context,
	assertionAudience, kid string,
) (workloadfed.ExchangeCandidate, error) {
	const q = `
SELECT i.id, i.account_id, i.name, i.issuer, i.profile, i.assertion_audience,
       i.state, i.not_after, i.etag, i.object_revision, i.disabled_at, i.retired_at,
       i.created_at, i.updated_at,
       k.id, k.kid, k.thumbprint_sha256, k.algorithm, k.public_key_pem,
       k.not_before, k.not_after, k.created_at,
       EXISTS (
           SELECT 1 FROM kaname.external_issuer_key_revocations kr
            WHERE kr.provider_id = i.id
              AND (kr.key_id = k.id OR kr.thumbprint_sha256 = k.thumbprint_sha256)
       ) AS key_revoked
  FROM kaname.external_issuers i
  JOIN kaname.external_issuer_keys k ON k.provider_id = i.id AND k.kid = $2
 WHERE i.assertion_audience = $1
   AND i.purpose = 'WORKLOAD'`
	var out workloadfed.ExchangeCandidate
	var profStr, stateStr string
	err := r.pool.QueryRow(ctx, q, assertionAudience, kid).Scan(
		&out.Provider.ID, &out.Provider.AccountID, &out.Provider.Name, &out.Provider.Issuer,
		&profStr, &out.Provider.AssertionAudience, &stateStr, &out.Provider.NotAfter,
		&out.Provider.ETag, &out.Provider.ObjectRevision, &out.Provider.DisabledAt,
		&out.Provider.RetiredAt, &out.Provider.CreatedAt, &out.Provider.UpdatedAt,
		&out.Key.ID, &out.Key.KID, &out.Key.ThumbprintSHA256, &out.Key.Algorithm,
		&out.Key.PublicKeyPEM, &out.Key.NotBefore, &out.Key.NotAfter, &out.Key.CreatedAt,
		&out.KeyRevoked,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExchangeCandidate{}, workloadfed.ErrUnknownProvider
	}
	if err != nil {
		return workloadfed.ExchangeCandidate{}, wrapPgErr(err, "WorkloadFedCandidate", assertionAudience)
	}
	out.Provider.Profile = workloadfed.Profile(profStr)
	out.Provider.State = workloadfed.IssuerState(stateStr)
	out.Key.ProviderID = out.Provider.ID
	return out, nil
}

// ResolveBindingForExchange resolves the active PROVIDER_REF binding, its pinned
// policy version, that policy's active JWKS snapshot, key membership, credential,
// SA status, reassignment fence, and (for IORI) active workload enrollment in one query.
func (r *WorkloadFederationRepo) ResolveBindingForExchange(
	ctx context.Context,
	providerID, subject, keyID, thumbprint string,
) (workloadfed.ExchangeBindingResolution, error) {
	const q = `
SELECT b.credential_id, b.provider_id, b.policy_version, b.policy_digest,
       b.account_id, b.sva_id, b.subject, b.profile_constraints,
       b.not_after, b.object_revision, b.created_at,
       p.digest, p.trust_mode, p.allowed_algorithms,
       p.max_jwt_lifetime_seconds, p.max_access_token_ttl_seconds,
       p.not_after, p.active_generation, p.created_at,
       s.generation, s.checksum_sha256, s.confirmed_at, s.stale_after, s.created_at,
       EXISTS (
           SELECT 1 FROM kaname.external_issuer_keyset_snapshot_keys sk
            WHERE sk.provider_id = p.provider_id
              AND sk.policy_version = p.version
              AND sk.generation = p.active_generation
              AND sk.key_id = $3
       ) AS key_in_snapshot,
       EXISTS (
           SELECT 1 FROM kaname.external_issuer_key_revocations kr
            WHERE kr.provider_id = b.provider_id
              AND (kr.key_id = $3 OR kr.thumbprint_sha256 = $4)
       ) AS key_revoked,
       c.expires_at, c.declared_audiences,
       sa.enabled,
       f.previous_sva_id, f.min_iat, f.retain_until, f.updated_at,
       e.cluster_id, e.account_id, e.application_id, e.provider_id, e.policy_version,
       e.namespace_uid, e.service_account_uid, e.confirmed_until, e.revision, e.revoked_at,
       e.created_at, e.updated_at,
       clock_timestamp()
  FROM kaname.federated_subject_bindings b
  JOIN kaname.external_issuer_policies p
    ON p.provider_id = b.provider_id AND p.version = b.policy_version AND p.account_id = b.account_id
  JOIN kaname.service_account_oauth_clients c
    ON c.id = b.credential_id AND c.sva_id = b.sva_id
   AND c.credential_kind = 'FEDERATED' AND c.trust_format = 'PROVIDER_REF'
  JOIN kaname.service_accounts sa
    ON sa.id = b.sva_id AND sa.account_id = b.account_id
  LEFT JOIN kaname.external_issuer_keyset_snapshots s
    ON s.provider_id = p.provider_id AND s.policy_version = p.version AND s.generation = p.active_generation
  LEFT JOIN kaname.federation_subject_fences f
    ON f.provider_id = b.provider_id AND f.subject = b.subject
  LEFT JOIN kaname.iori_workload_enrollments e
    ON e.cluster_id = b.profile_constraints->'iori'->>'cluster_id'
   AND e.account_id = b.account_id
   AND e.application_id = b.profile_constraints->'iori'->>'application_id'
 WHERE b.provider_id = $1 AND b.subject = $2`

	var out workloadfed.ExchangeBindingResolution
	var constraintsRaw []byte
	var trustModeStr string
	var snapGen *int64
	var snapChecksum *string
	var snapConfirmed, snapStale, snapCreated *time.Time
	var fencePrevSA *string
	var fenceMinIAT, fenceRetain, fenceUpdated *time.Time
	var enrCluster, enrAccount, enrApp, enrProvider, enrNsUID, enrSaUID *string
	var enrPolicyVer, enrRevision *int64
	var enrConfirmedUntil, enrRevokedAt, enrCreated, enrUpdated *time.Time

	err := r.pool.QueryRow(ctx, q, providerID, subject, keyID, thumbprint).Scan(
		&out.Binding.CredentialID, &out.Binding.ProviderID, &out.Binding.PolicyVersion,
		&out.Binding.PolicyDigest, &out.Binding.AccountID, &out.Binding.SvaID,
		&out.Binding.Subject, &constraintsRaw, &out.Binding.NotAfter,
		&out.Binding.ObjectRevision, &out.Binding.CreatedAt,
		&out.Policy.Digest, &trustModeStr, &out.Policy.AllowedAlgorithms,
		&out.Policy.MaxJWTLifetimeSeconds, &out.Policy.MaxAccessTokenTTLSeconds,
		&out.Policy.NotAfter, &out.Policy.ActiveGeneration, &out.Policy.CreatedAt,
		&snapGen, &snapChecksum, &snapConfirmed, &snapStale, &snapCreated,
		&out.KeyInSnapshot, &out.KeyRevoked,
		&out.CredentialExpires, &out.DeclaredAudiences,
		&out.SAEnabled,
		&fencePrevSA, &fenceMinIAT, &fenceRetain, &fenceUpdated,
		&enrCluster, &enrAccount, &enrApp, &enrProvider, &enrPolicyVer,
		&enrNsUID, &enrSaUID, &enrConfirmedUntil, &enrRevision, &enrRevokedAt,
		&enrCreated, &enrUpdated,
		&out.DBNow,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadfed.ExchangeBindingResolution{}, workloadfed.ErrUnknownBinding
	}
	if err != nil {
		return workloadfed.ExchangeBindingResolution{}, wrapPgErr(err, "FederatedSubjectBinding", providerID)
	}
	out.Policy.ProviderID = out.Binding.ProviderID
	out.Policy.Version = out.Binding.PolicyVersion
	out.Policy.AccountID = out.Binding.AccountID
	out.Policy.TrustMode = workloadfed.TrustMode(trustModeStr)
	if len(constraintsRaw) > 0 {
		if err := json.Unmarshal(constraintsRaw, &out.Binding.ProfileConstraints); err != nil {
			return workloadfed.ExchangeBindingResolution{}, fmt.Errorf("workloadfed: decode profile constraints: %w", err)
		}
	}
	if snapGen != nil {
		out.Snapshot = workloadfed.KeysetSnapshot{
			ProviderID:     out.Policy.ProviderID,
			PolicyVersion:  out.Policy.Version,
			Generation:     *snapGen,
			ChecksumSHA256: derefString(snapChecksum),
			StaleAfter:     snapStale,
		}
		if snapConfirmed != nil {
			out.Snapshot.ConfirmedAt = *snapConfirmed
		}
		if snapCreated != nil {
			out.Snapshot.CreatedAt = *snapCreated
		}
	}
	if fenceMinIAT != nil {
		out.Fence = &workloadfed.SubjectFence{
			ProviderID:    out.Binding.ProviderID,
			Subject:       out.Binding.Subject,
			PreviousSvaID: derefString(fencePrevSA),
			MinIAT:        *fenceMinIAT,
		}
		if fenceRetain != nil {
			out.Fence.RetainUntil = *fenceRetain
		}
		if fenceUpdated != nil {
			out.Fence.UpdatedAt = *fenceUpdated
		}
	}
	if enrCluster != nil && enrConfirmedUntil != nil && enrPolicyVer != nil && enrRevision != nil {
		enr := &workloadfed.IoriEnrollment{
			ClusterID:         *enrCluster,
			AccountID:         derefString(enrAccount),
			ApplicationID:     derefString(enrApp),
			ProviderID:        derefString(enrProvider),
			PolicyVersion:     *enrPolicyVer,
			NamespaceUID:      derefString(enrNsUID),
			ServiceAccountUID: derefString(enrSaUID),
			ConfirmedUntil:    *enrConfirmedUntil,
			Revision:          *enrRevision,
			RevokedAt:         enrRevokedAt,
		}
		if enrCreated != nil {
			enr.CreatedAt = *enrCreated
		}
		if enrUpdated != nil {
			enr.UpdatedAt = *enrUpdated
		}
		out.Enrollment = enr
	}
	return out, nil
}

// UpsertIoriEnrollment registers or renews a platform-verified Iori workload
// enrollment (clusterId/accountId/applicationId -> provider, policy version,
// namespace/SA UIDs, confirmed_until) with monotonic revision CAS
// (06-kubernetes-iori.md, ADR-0005).
func (r *WorkloadFederationRepo) UpsertIoriEnrollment(
	ctx context.Context,
	in workloadfed.IoriEnrollment,
	expectedRevision int64,
	actor string,
) (workloadfed.IoriEnrollment, error) {
	if in.ClusterID == "" || in.AccountID == "" || in.ApplicationID == "" ||
		in.ProviderID == "" || in.PolicyVersion < 1 ||
		in.NamespaceUID == "" || in.ServiceAccountUID == "" ||
		in.ConfirmedUntil.IsZero() || actor == "" || expectedRevision < 0 {
		return workloadfed.IoriEnrollment{}, workloadfed.ErrInvalidArgument
	}
	var out workloadfed.IoriEnrollment
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var curRev int64
		var curRevoked *time.Time
		qerr := tx.QueryRow(ctx, `
SELECT revision, revoked_at
  FROM kaname.iori_workload_enrollments
 WHERE cluster_id = $1 AND account_id = $2 AND application_id = $3
   FOR UPDATE`, in.ClusterID, in.AccountID, in.ApplicationID).Scan(&curRev, &curRevoked)
		switch {
		case errors.Is(qerr, pgx.ErrNoRows):
			if expectedRevision != 0 {
				return workloadfed.ErrEnrollmentRevisionConflict
			}
			err := tx.QueryRow(ctx, `
INSERT INTO kaname.iori_workload_enrollments (
    cluster_id, account_id, application_id, provider_id, policy_version,
    namespace_uid, service_account_uid, confirmed_until, revision, revoked_at,
    created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, NULL, clock_timestamp(), clock_timestamp())
RETURNING cluster_id, account_id, application_id, provider_id, policy_version,
          namespace_uid, service_account_uid, confirmed_until, revision, revoked_at,
          created_at, updated_at`,
				in.ClusterID, in.AccountID, in.ApplicationID, in.ProviderID, in.PolicyVersion,
				in.NamespaceUID, in.ServiceAccountUID, in.ConfirmedUntil.UTC(),
			).Scan(
				&out.ClusterID, &out.AccountID, &out.ApplicationID, &out.ProviderID, &out.PolicyVersion,
				&out.NamespaceUID, &out.ServiceAccountUID, &out.ConfirmedUntil, &out.Revision, &out.RevokedAt,
				&out.CreatedAt, &out.UpdatedAt,
			)
			if err != nil {
				return wrapPgErr(err, "IoriWorkloadEnrollment", in.ApplicationID)
			}
		case qerr == nil:
			// Late retries after revocation or with stale revision MUST fail closed.
			if expectedRevision != curRev {
				return workloadfed.ErrEnrollmentRevisionConflict
			}
			nextRev := curRev + 1
			err := tx.QueryRow(ctx, `
UPDATE kaname.iori_workload_enrollments
   SET provider_id = $4,
       policy_version = $5,
       namespace_uid = $6,
       service_account_uid = $7,
       confirmed_until = $8,
       revision = $9,
       revoked_at = NULL,
       updated_at = clock_timestamp()
 WHERE cluster_id = $1 AND account_id = $2 AND application_id = $3
RETURNING cluster_id, account_id, application_id, provider_id, policy_version,
          namespace_uid, service_account_uid, confirmed_until, revision, revoked_at,
          created_at, updated_at`,
				in.ClusterID, in.AccountID, in.ApplicationID, in.ProviderID, in.PolicyVersion,
				in.NamespaceUID, in.ServiceAccountUID, in.ConfirmedUntil.UTC(), nextRev,
			).Scan(
				&out.ClusterID, &out.AccountID, &out.ApplicationID, &out.ProviderID, &out.PolicyVersion,
				&out.NamespaceUID, &out.ServiceAccountUID, &out.ConfirmedUntil, &out.Revision, &out.RevokedAt,
				&out.CreatedAt, &out.UpdatedAt,
			)
			if err != nil {
				return wrapPgErr(err, "IoriWorkloadEnrollment", in.ApplicationID)
			}
		default:
			return wrapPgErr(qerr, "IoriWorkloadEnrollment", in.ApplicationID)
		}
		return insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.iori_enrollment_confirmed",
			TenantAccountID: out.AccountID,
			Payload: map[string]any{
				"actor":               actor,
				"cluster_id":          out.ClusterID,
				"account_id":          out.AccountID,
				"application_id":      out.ApplicationID,
				"provider_id":         out.ProviderID,
				"policy_version":      out.PolicyVersion,
				"namespace_uid":       out.NamespaceUID,
				"service_account_uid": out.ServiceAccountUID,
				"confirmed_until":     out.ConfirmedUntil.UTC().Format(time.RFC3339),
				"revision":            out.Revision,
			},
		})
	})
	return out, err
}

// RevokeIoriEnrollment revokes an Iori workload enrollment, bumps its revision
// (rejecting late stale retries), and emits invalidation events for any bound
// PROVIDER_REF credentials matching this Iori application.
func (r *WorkloadFederationRepo) RevokeIoriEnrollment(
	ctx context.Context,
	clusterID, accountID, applicationID, actor string,
) (int64, error) {
	if clusterID == "" || accountID == "" || applicationID == "" || actor == "" {
		return 0, workloadfed.ErrInvalidArgument
	}
	var newRev int64
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var curRev int64
		var providerID string
		err := tx.QueryRow(ctx, `
SELECT revision, provider_id
  FROM kaname.iori_workload_enrollments
 WHERE cluster_id = $1 AND account_id = $2 AND application_id = $3
   FOR UPDATE`, clusterID, accountID, applicationID).Scan(&curRev, &providerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrEnrollmentInvalid
		}
		if err != nil {
			return wrapPgErr(err, "IoriWorkloadEnrollment", applicationID)
		}
		newRev = curRev + 1
		if _, err := tx.Exec(ctx, `
UPDATE kaname.iori_workload_enrollments
   SET revoked_at = COALESCE(revoked_at, clock_timestamp()),
       revision = $4,
       updated_at = clock_timestamp()
 WHERE cluster_id = $1 AND account_id = $2 AND application_id = $3`,
			clusterID, accountID, applicationID, newRev); err != nil {
			return wrapPgErr(err, "IoriWorkloadEnrollment", applicationID)
		}
		// Emit invalidation for any active PROVIDER_REF binding referencing this Iori app.
		rows, err := tx.Query(ctx, `
SELECT credential_id, object_revision
  FROM kaname.federated_subject_bindings
 WHERE provider_id = $1
   AND account_id = $2
   AND profile_constraints->'iori'->>'cluster_id' = $3
   AND profile_constraints->'iori'->>'application_id' = $4`,
			providerID, accountID, clusterID, applicationID)
		if err != nil {
			return wrapPgErr(err, "FederatedSubjectBinding", applicationID)
		}
		type invTarget struct {
			credID string
			rev    int64
		}
		var targets []invTarget
		for rows.Next() {
			var t invTarget
			if err := rows.Scan(&t.credID, &t.rev); err != nil {
				rows.Close()
				return err
			}
			targets = append(targets, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, t := range targets {
			if err := insertInvalidationEventTx(ctx, tx, workloadfed.InvalidationBindingRevoked, accountID, t.credID, t.rev+newRev); err != nil {
				return err
			}
		}
		return insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.iori_enrollment_revoked",
			TenantAccountID: accountID,
			Payload: map[string]any{
				"actor":          actor,
				"cluster_id":     clusterID,
				"account_id":     accountID,
				"application_id": applicationID,
				"provider_id":    providerID,
				"revision":       newRev,
			},
		})
	})
	return newRev, err
}

// ConfirmExchangeAndAudit re-confirms the entire active R4 trust chain and
// authoritative deadlines on primary PostgreSQL under canonical row locks
// evaluated against post-lock clock_timestamp(), updates last_used_at
// monotonically, and atomically writes the mandatory compliance audit_outbox
// record before the caller may release the minted access token (ADR-0005).
func (r *WorkloadFederationRepo) ConfirmExchangeAndAudit(
	ctx context.Context,
	req workloadfed.ConfirmExchangeRequest,
) error {
	if req.AccountID == "" || req.ProviderID == "" || req.PolicyVersion < 1 ||
		req.SourceKeyID == "" || req.CredentialID == "" || req.SvaID == "" ||
		req.MintedJTI == "" || req.IssuedAudience == "" {
		return workloadfed.ErrInvalidArgument
	}

	return r.withProviderBinding(ctx, req.CredentialID, req.SvaID, func(tx pgx.Tx) error {
		// 0. Lock kaname.accounts (FOR KEY SHARE) and verify active/non-suspended state
		// against kaname.active_account_ids (kaname#1061).
		var accountActive bool
		err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM kaname.active_account_ids aa WHERE aa.account_id = a.id
)
  FROM kaname.accounts a
 WHERE a.id = $1
   FOR KEY SHARE`, req.AccountID).Scan(&accountActive)
		if errors.Is(err, pgx.ErrNoRows) || !accountActive {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "Account", req.AccountID)
		}
		if err := lockFederatedCredentialWriteTable(ctx, tx, req.CredentialID); err != nil {
			return err
		}

		// 1. Lock external_issuers (FOR KEY SHARE, compatible with concurrent exchanges, serialized against disable/revoke).
		var issuerState, issuerProfile string
		var issuerNotAfter *time.Time
		err = tx.QueryRow(ctx, `
SELECT state, profile, not_after
  FROM kaname.external_issuers
 WHERE id = $1 AND account_id = $2 AND purpose = 'WORKLOAD'
   FOR KEY SHARE`, req.ProviderID, req.AccountID).Scan(&issuerState, &issuerProfile, &issuerNotAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuer", req.ProviderID)
		}
		if issuerState != string(workloadfed.IssuerStateActive) {
			return workloadfed.ErrChainInactive
		}

		// 2. Lock external_issuer_policies and re-verify exact policy_digest & active_generation.
		var policyDigest, trustMode string
		var policyNotAfter *time.Time
		var activeGen int64
		err = tx.QueryRow(ctx, `
SELECT digest, trust_mode, not_after, active_generation
  FROM kaname.external_issuer_policies
 WHERE provider_id = $1 AND version = $2 AND account_id = $3
   FOR KEY SHARE`, req.ProviderID, req.PolicyVersion, req.AccountID).Scan(&policyDigest, &trustMode, &policyNotAfter, &activeGen)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerPolicy", req.ProviderID)
		}
		if activeGen < 1 {
			return workloadfed.ErrChainInactive
		}
		if req.PolicyDigest != "" && policyDigest != req.PolicyDigest {
			return workloadfed.ErrPolicyDigestMismatch
		}
		if req.KeysetGeneration > 0 && activeGen != req.KeysetGeneration {
			return workloadfed.ErrChainInactive
		}

		// 3. Lock key + confirm active snapshot membership and absence of emergency revocation.
		var keyThumb string
		var keyNotBefore, keyNotAfter *time.Time
		err = tx.QueryRow(ctx, `
SELECT thumbprint_sha256, not_before, not_after
  FROM kaname.external_issuer_keys
 WHERE provider_id = $1 AND id = $2
   FOR KEY SHARE`, req.ProviderID, req.SourceKeyID).Scan(&keyThumb, &keyNotBefore, &keyNotAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerKey", req.SourceKeyID)
		}
		if req.SourceKeyThumbprint != "" && keyThumb != req.SourceKeyThumbprint {
			return workloadfed.ErrChainInactive
		}
		var keyRevoked bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM kaname.external_issuer_key_revocations
     WHERE provider_id = $1 AND (key_id = $2 OR thumbprint_sha256 = $3)
)`, req.ProviderID, req.SourceKeyID, keyThumb).Scan(&keyRevoked); err != nil {
			return wrapPgErr(err, "ExternalIssuerKeyRevocation", req.SourceKeyID)
		}
		if keyRevoked {
			return workloadfed.ErrKeyMaterialRevoked
		}

		var snapStale *time.Time
		var keyInSnap bool
		err = tx.QueryRow(ctx, `
SELECT s.stale_after,
       EXISTS (
           SELECT 1 FROM kaname.external_issuer_keyset_snapshot_keys sk
            WHERE sk.provider_id = s.provider_id
              AND sk.policy_version = s.policy_version
              AND sk.generation = s.generation
              AND sk.key_id = $4
       )
  FROM kaname.external_issuer_keyset_snapshots s
 WHERE s.provider_id = $1 AND s.policy_version = $2 AND s.generation = $3`,
			req.ProviderID, req.PolicyVersion, activeGen, req.SourceKeyID).Scan(&snapStale, &keyInSnap)
		if errors.Is(err, pgx.ErrNoRows) || !keyInSnap {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "ExternalIssuerKeysetSnapshot", req.ProviderID)
		}

		// 4. Lock service_accounts.
		var saEnabled bool
		err = tx.QueryRow(ctx, `
SELECT enabled
  FROM kaname.service_accounts
 WHERE id = $1 AND account_id = $2
   FOR KEY SHARE`, req.SvaID, req.AccountID).Scan(&saEnabled)
		if errors.Is(err, pgx.ErrNoRows) || !saEnabled {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "ServiceAccount", req.SvaID)
		}

		// 5. Lock service_account_oauth_clients.
		var credExpires *time.Time
		err = tx.QueryRow(ctx, `
SELECT expires_at
  FROM kaname.service_account_oauth_clients
 WHERE id = $1 AND sva_id = $2
   AND credential_kind = 'FEDERATED' AND trust_format = 'PROVIDER_REF'
   FOR KEY SHARE`, req.CredentialID, req.SvaID).Scan(&credExpires)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return wrapPgErr(err, "SAOAuthClient", req.CredentialID)
		}

		// 6. Lock federated_subject_bindings + verify policy_digest + verify fence.
		var bindingSubject, bindingDigest string
		var bindingNotAfter *time.Time
		var bindingConstraintsRaw []byte
		err = tx.QueryRow(ctx, `
SELECT subject, policy_digest, not_after, profile_constraints
  FROM kaname.federated_subject_bindings
 WHERE credential_id = $1
   AND provider_id = $2
   AND policy_version = $3
   AND account_id = $4
   AND sva_id = $5
   FOR KEY SHARE NOWAIT`,
			req.CredentialID, req.ProviderID, req.PolicyVersion, req.AccountID, req.SvaID,
		).Scan(&bindingSubject, &bindingDigest, &bindingNotAfter, &bindingConstraintsRaw)
		if errors.Is(err, pgx.ErrNoRows) {
			return workloadfed.ErrChainInactive
		}
		if err != nil {
			return providerBindingLockError(err, req.CredentialID)
		}
		if bindingDigest != policyDigest || (req.PolicyDigest != "" && bindingDigest != req.PolicyDigest) {
			return workloadfed.ErrPolicyDigestMismatch
		}

		var fenceMinIAT time.Time
		ferr := tx.QueryRow(ctx, `
SELECT min_iat
  FROM kaname.federation_subject_fences
 WHERE provider_id = $1 AND subject = $2`, req.ProviderID, bindingSubject).Scan(&fenceMinIAT)
		if ferr == nil {
			if !req.SubjectIAT.After(fenceMinIAT) {
				return workloadfed.ErrReassignmentFenced
			}
		} else if !errors.Is(ferr, pgx.ErrNoRows) {
			return wrapPgErr(ferr, "FederationSubjectFence", req.ProviderID)
		}

		// 7. For IORI profile, lock and verify active iori_workload_enrollments
		// matching (clusterId, accountId, applicationId, providerId, policyVersion,
		// namespaceUID, serviceAccountUID) and bind enrollment confirmed_until.
		var enrollmentConfirmedUntil *time.Time
		var enrollmentRevision int64
		if issuerProfile == string(workloadfed.ProfileIori) || req.Profile == workloadfed.ProfileIori {
			var bc workloadfed.ProfileConstraints
			if len(bindingConstraintsRaw) > 0 {
				if err := json.Unmarshal(bindingConstraintsRaw, &bc); err != nil {
					return workloadfed.ErrEnrollmentInvalid
				}
			}
			ic := bc.Iori
			if ic == nil {
				ic = req.Iori
			}
			if ic == nil || ic.ClusterID == "" || ic.ApplicationID == "" || ic.AccountID != req.AccountID ||
				ic.NamespaceUID == "" || ic.ServiceAccountUID == "" {
				return workloadfed.ErrEnrollmentInvalid
			}
			var enrProvider, enrNsUID, enrSaUID string
			var enrPolicyVer int64
			var enrUntil time.Time
			var enrRevokedAt *time.Time
			err := tx.QueryRow(ctx, `
SELECT provider_id, policy_version, namespace_uid, service_account_uid, confirmed_until, revision, revoked_at
  FROM kaname.iori_workload_enrollments
 WHERE cluster_id = $1 AND account_id = $2 AND application_id = $3
   FOR KEY SHARE`, ic.ClusterID, req.AccountID, ic.ApplicationID).Scan(
				&enrProvider, &enrPolicyVer, &enrNsUID, &enrSaUID, &enrUntil, &enrollmentRevision, &enrRevokedAt,
			)
			if errors.Is(err, pgx.ErrNoRows) {
				return workloadfed.ErrEnrollmentInvalid
			}
			if err != nil {
				return wrapPgErr(err, "IoriWorkloadEnrollment", ic.ApplicationID)
			}
			if enrRevokedAt != nil ||
				enrProvider != req.ProviderID ||
				enrPolicyVer != req.PolicyVersion ||
				enrNsUID != ic.NamespaceUID ||
				enrSaUID != ic.ServiceAccountUID {
				return workloadfed.ErrEnrollmentInvalid
			}
			enrollmentConfirmedUntil = &enrUntil
		}

		// 8. Authoritative post-lock wall-clock check via clock_timestamp() (NOT
		// transaction_timestamp()/now(), which freezes before lock waits!).
		var dbNow time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
			return wrapPgErr(err, "ClockTimestamp", req.CredentialID)
		}
		if trustMode != string(workloadfed.TrustModePinned) && (snapStale == nil || !dbNow.Before(*snapStale)) {
			return workloadfed.ErrSnapshotStale
		}
		if !dbNow.Before(req.SubjectEXP) || !dbNow.Before(req.ExpiresAt) {
			return workloadfed.ErrExchangeExpired
		}
		for _, limit := range []*time.Time{issuerNotAfter, policyNotAfter, keyNotAfter, bindingNotAfter, credExpires, enrollmentConfirmedUntil} {
			if limit != nil && !dbNow.Before(*limit) {
				return workloadfed.ErrExchangeExpired
			}
			if limit != nil && req.ExpiresAt.After(*limit) {
				return workloadfed.ErrExchangeExpired
			}
		}
		if keyNotBefore != nil && dbNow.Before(*keyNotBefore) {
			return workloadfed.ErrChainInactive
		}

		// 9. Monotonic last_used_at update (coalesced to avoid write amplification on hot loops).
		if _, err := tx.Exec(ctx, `
UPDATE kaname.service_account_oauth_clients
   SET last_used_at = GREATEST(COALESCE(last_used_at, '-infinity'::timestamptz), clock_timestamp())
 WHERE id = $1
   AND (last_used_at IS NULL OR last_used_at < clock_timestamp() - interval '1 second')`, req.CredentialID); err != nil {
			return wrapPgErr(err, "SAOAuthClient", req.CredentialID)
		}

		// 10. Mandatory atomic compliance audit record (NEVER stores raw JWT, access token, or PEM).
		payload := map[string]any{
			"actor_type":        "service_account",
			"actor_id":          req.SvaID,
			"provider_id":       req.ProviderID,
			"policy_version":    req.PolicyVersion,
			"policy_digest":     policyDigest,
			"keyset_generation": activeGen,
			"source_key_id":     req.SourceKeyID,
			"key_thumbprint":    keyThumb,
			"credential_id":     req.CredentialID,
			"sva_id":            req.SvaID,
			"subject_hash":      req.SubjectHash,
			"jti":               req.MintedJTI,
			"requested_aud":     req.RequestedAudience,
			"issued_aud":        req.IssuedAudience,
			"expires_at":        req.ExpiresAt.UTC().Format(time.RFC3339),
			"outcome":           "accepted",
		}
		if enrollmentRevision > 0 {
			payload["iori_enrollment_revision"] = enrollmentRevision
		}
		if strings.TrimSpace(req.ExternalJTI) != "" {
			payload["external_jti"] = req.ExternalJTI
		}
		return insertAuditEventTx(ctx, tx, service.AuditEvent{
			EventType:       "iam.workload_federation.token_exchanged",
			TenantAccountID: req.AccountID,
			Payload:         payload,
		})
	})
}

func insertInvalidationEventTx(
	ctx context.Context,
	tx pgx.Tx,
	kind workloadfed.InvalidationKind,
	accountID, objectID string,
	objectRevision int64,
) error {
	_, err := tx.Exec(ctx, `
INSERT INTO kaname.federation_invalidation_events (
    event_id, kind, account_id, object_id, object_revision
) VALUES ($1, $2, $3, $4, $5)`,
		newAuditEventID(), string(kind), accountID, objectID, objectRevision)
	if err != nil {
		return wrapPgErr(err, "FederationInvalidationEvent", objectID)
	}
	return nil
}

func marshalJSONObject(m map[string]any) (string, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
