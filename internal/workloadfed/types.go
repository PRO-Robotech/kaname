// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package workloadfed implements the R4 workload identity federation domain
// (external account issuers, immutable policies, local JWKS snapshots,
// PROVIDER_REF bindings, RFC 8693 token exchange verification, and profile
// claim rules — kaname#1185-core / kaname#1186-core, ADR-0003).
package workloadfed

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// RFC 8693 protocol constants and R4 policy ceilings (declared in this package
// to avoid mutating corelib/go.mod during the P0 slice; see ADR-0003).
const (
	RFC8693GrantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	RFC8693SubjectJWT    = "urn:ietf:params:oauth:token-type:jwt"
	RFC8693IssuedAccess  = "urn:ietf:params:oauth:token-type:access_token"

	// ModeR4ProviderRef is the closed signed claim value marking an R4
	// PROVIDER_REF exchanged access token in kaname_fed_mode.
	ModeR4ProviderRef = "r4_provider_ref"

	// MaxWorkloadAccessTokenTTL is the hard ceiling for R4 exchanged access tokens.
	MaxWorkloadAccessTokenTTL = 5 * time.Minute

	// MaxR4FreshnessWindow is the E03/R4 positive revocation confirmation ceiling
	// enforced on presentedCredential and /internal/tokens/introspect when R4
	// workload token exchange is enabled (ADR-0005).
	MaxR4FreshnessWindow = 2 * time.Second

	// DefaultMaxJWTLifetime is the default upper bound on (exp - iat) of an
	// external subject_token (covers 1h Kubernetes projected tokens).
	DefaultMaxJWTLifetime = time.Hour

	// DefaultSnapshotFreshness is the default freshness window for automatic
	// key sources (MANAGED_PUSH / OIDC_JWKS).
	DefaultSnapshotFreshness = 30 * time.Minute

	// MaxKeysPerSnapshot caps the number of active public keys in one snapshot.
	MaxKeysPerSnapshot = 32

	// MaxSubjectTokenBytes caps the serialized length of an inbound subject_token.
	MaxSubjectTokenBytes = 16 << 10

	// MaxJSONDepth caps nesting depth when parsing untrusted JWT header/payload JSON.
	MaxJSONDepth = 8
)

// Purpose identifies the immutable purpose of an account-scoped IdentityProvider
// (kaname#1185, kaname#1194, ADR-0008). Never inferred from ID prefix, issuer, sub, or email.
type Purpose string

const (
	PurposeWorkload   Purpose = "WORKLOAD"
	PurposeHumanLogin Purpose = "HUMAN_LOGIN"
)

// Valid reports whether p belongs to the closed IdentityProvider purpose dictionary.
func (p Purpose) Valid() bool {
	return p == PurposeWorkload || p == PurposeHumanLogin
}

// HumanProtocol identifies the corporate SSO protocol of a HUMAN_LOGIN IdentityProvider.
type HumanProtocol string

const (
	HumanProtocolOIDC HumanProtocol = "OIDC"
	HumanProtocolSAML HumanProtocol = "SAML"
)

// Valid reports whether p belongs to the closed HUMAN_LOGIN protocol dictionary.
func (p HumanProtocol) Valid() bool {
	return p == HumanProtocolOIDC || p == HumanProtocolSAML
}

// Readiness summarizes non-secret operational readiness separately from lifecycle state.
type Readiness string

const (
	ReadinessNotReady Readiness = "NOT_READY"
	ReadinessReady    Readiness = "READY"
	ReadinessDegraded Readiness = "DEGRADED"
	ReadinessFailed   Readiness = "FAILED"
)

// TransportTrustMode defines server TLS verification policy for an approved HTTPS origin.
type TransportTrustMode string

const (
	TransportTrustSystem   TransportTrustMode = "SYSTEM"
	TransportTrustCustomCA TransportTrustMode = "CUSTOM_CA"
)

// Valid reports whether m belongs to the closed transport trust mode dictionary.
func (m TransportTrustMode) Valid() bool {
	return m == TransportTrustSystem || m == TransportTrustCustomCA
}

// TransportTrustOrigin pins TLS server verification for one exact HTTPS origin.
type TransportTrustOrigin struct {
	Origin                         string             `json:"origin"`
	Mode                           TransportTrustMode `json:"mode"`
	CACertificatesPEM              []string           `json:"ca_certificates_pem,omitempty"`
	CACertificateThumbprintsSHA256 []string           `json:"ca_certificate_thumbprints_sha256,omitempty"`
}

// TransportTrust holds normalized outbound HTTPS server trust policies.
type TransportTrust struct {
	Origins []TransportTrustOrigin `json:"origins,omitempty"`
}

// TransportTrustDigestItem is the canonical digest representation of one HTTPS origin policy.
type TransportTrustDigestItem struct {
	Origin                         string             `json:"origin"`
	Mode                           TransportTrustMode `json:"mode"`
	CACertificateThumbprintsSHA256 []string           `json:"ca_certificate_thumbprints_sha256,omitempty"`
}

// OidcConfig stores non-secret OIDC corporate login provider settings (kaname#1194).
type OidcConfig struct {
	Issuer          string   `json:"issuer"`
	ClientID        string   `json:"client_id"`
	ClientSecretRef string   `json:"client_secret_ref,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	DiscoveryURL    string   `json:"discovery_url,omitempty"`
}

// SamlConfig stores non-secret SAML 2.0 corporate login provider settings (kaname#1194).
type SamlConfig struct {
	EntityID     string `json:"entity_id"`
	MetadataRef  string `json:"metadata_ref,omitempty"`
	MetadataURL  string `json:"metadata_url,omitempty"`
	NameIDFormat string `json:"name_id_format,omitempty"`
}

// CheckOutcome captures one isolated diagnostic result returned by IdentityProvider.Test.
type CheckOutcome struct {
	Status                      string   `json:"status"`
	Code                        string   `json:"code,omitempty"`
	Message                     string   `json:"message,omitempty"`
	Origin                      string   `json:"origin,omitempty"`
	VerifiedCAThumbprintsSHA256 []string `json:"verified_ca_thumbprints_sha256,omitempty"`
	KeyCount                    int      `json:"key_count,omitempty"`
}

// TestSummary stores the last persisted non-secret :test outcome on an IdentityProvider.
type TestSummary struct {
	Kind           string       `json:"kind"`
	Passed         bool         `json:"passed"`
	TestedAt       time.Time    `json:"tested_at"`
	TestedRevision int64        `json:"tested_revision"`
	TLSCheck       CheckOutcome `json:"tls_check"`
	MetadataCheck  CheckOutcome `json:"metadata_check"`
	KeysCheck      CheckOutcome `json:"keys_check"`
	EndToEndCheck  CheckOutcome `json:"end_to_end_check"`
}

// Profile identifies the workload source claim contract enforced during exchange.
type Profile string

const (
	ProfileKubernetes    Profile = "KUBERNETES"
	ProfileIori          Profile = "IORI"
	ProfileGitHubActions Profile = "GITHUB_ACTIONS"
	ProfileGitLabCI      Profile = "GITLAB_CI"
	ProfileJWTWorkload   Profile = "JWT_WORKLOAD"
)

// Valid reports whether p belongs to the closed R4 profile dictionary.
func (p Profile) Valid() bool {
	switch p {
	case ProfileKubernetes, ProfileIori, ProfileGitHubActions, ProfileGitLabCI, ProfileJWTWorkload:
		return true
	default:
		return false
	}
}

// TrustMode defines how public keys for a policy version are sourced.
type TrustMode string

const (
	TrustModeManagedPush TrustMode = "MANAGED_PUSH"
	TrustModeOIDCJWKS    TrustMode = "OIDC_JWKS"
	TrustModePinned      TrustMode = "PINNED"
)

// Valid reports whether m belongs to the closed trust-mode dictionary.
func (m TrustMode) Valid() bool {
	switch m {
	case TrustModeManagedPush, TrustModeOIDCJWKS, TrustModePinned:
		return true
	default:
		return false
	}
}

// IssuerState is the lifecycle state of an account-scoped IdentityProvider.
type IssuerState string

const (
	IssuerStatePendingKeys IssuerState = "PENDING_KEYS"
	IssuerStateActive      IssuerState = "ACTIVE"
	IssuerStateDraft       IssuerState = "DRAFT"
	IssuerStateEnabled     IssuerState = "ENABLED"
	IssuerStateDisabled    IssuerState = "DISABLED"
	IssuerStateRetired     IssuerState = "RETIRED"
)

// ValidForPurpose reports whether s is a valid lifecycle state for purpose p.
func (s IssuerState) ValidForPurpose(p Purpose) bool {
	switch p {
	case PurposeWorkload:
		return s == IssuerStatePendingKeys || s == IssuerStateActive || s == IssuerStateDisabled || s == IssuerStateRetired
	case PurposeHumanLogin:
		return s == IssuerStateDraft || s == IssuerStateEnabled || s == IssuerStateDisabled || s == IssuerStateRetired
	default:
		return false
	}
}

// InvalidationKind is the closed event kind written to federation_invalidation_events.
type InvalidationKind string

const (
	InvalidationBindingRevoked   InvalidationKind = "FEDERATION_BINDING_REVOKED"
	InvalidationKeyRevoked       InvalidationKind = "FEDERATION_KEY_REVOKED"
	InvalidationProviderDisabled InvalidationKind = "FEDERATION_PROVIDER_DISABLED"
	InvalidationSADisabled       InvalidationKind = "FEDERATION_SA_DISABLED"
	InvalidationKeysetPublished  InvalidationKind = "FEDERATION_KEYSET_PUBLISHED"
)

// Sentinel errors returned by domain helpers and repositories.
var (
	ErrUnknownProvider            = errors.New("workloadfed: unknown external issuer")
	ErrUnknownKey                 = errors.New("workloadfed: unknown external issuer key")
	ErrUnknownBinding             = errors.New("workloadfed: unknown subject binding")
	ErrKeyMaterialRevoked         = errors.New("workloadfed: key material is emergency-revoked")
	ErrKeyMaterialConflict        = errors.New("workloadfed: kid already registered with different key material or algorithm")
	ErrGenerationConflict         = errors.New("workloadfed: snapshot expected generation mismatch")
	ErrPolicyDigestMismatch       = errors.New("workloadfed: policy digest does not match agreed policy version")
	ErrAccountMismatch            = errors.New("workloadfed: issuer, policy, and service account must belong to the same account")
	ErrChainInactive              = errors.New("workloadfed: trust chain is no longer active")
	ErrExchangeExpired            = errors.New("workloadfed: trust chain or subject token deadline elapsed")
	ErrInvalidProfileClaims       = errors.New("workloadfed: external JWT failed profile claim rules")
	ErrReassignmentFenced         = errors.New("workloadfed: external JWT issued at or before subject reassignment fence")
	ErrSnapshotStale              = errors.New("workloadfed: keyset snapshot is stale")
	ErrAmbiguousTarget            = errors.New("workloadfed: output audience is ambiguous or not permitted")
	ErrInvalidArgument            = errors.New("workloadfed: invalid argument")
	ErrBindingAlreadyExists       = errors.New("workloadfed: binding already exists for (provider_id, subject)")
	ErrReplacementMismatch        = errors.New("workloadfed: replacement target does not match service account, provider, and subject")
	ErrETagMismatch               = errors.New("workloadfed: expected etag does not match current issuer etag")
	ErrRetirePrecondition         = errors.New("workloadfed: external issuer must be disabled and have no active bindings before retirement")
	ErrPublisherForbidden         = errors.New("workloadfed: publisher identity or source_ref is not approved for this policy")
	ErrEnrollmentInvalid          = errors.New("workloadfed: iori workload enrollment is missing, mismatched, revoked, or expired")
	ErrEnrollmentRevisionConflict = errors.New("workloadfed: iori workload enrollment revision conflict")
	ErrIdempotencyConflict        = errors.New("workloadfed: idempotency key already used with different request")
	ErrPurposeMismatch            = errors.New("workloadfed: identity provider purpose does not match this operation")
	ErrSessionNotFresh            = errors.New("workloadfed: re-authentication required: session is not fresh")
	ErrHumanLoginDisabled         = errors.New("workloadfed: HUMAN_LOGIN corporate login runtime (kaname#1194) is not enabled")
	ErrLegacyFieldLoss            = errors.New("workloadfed: legacy Account API cannot mutate policy without losing transportTrust or verificationProfileId")
	ErrTransportTrustInvalid      = errors.New("workloadfed: invalid transportTrust configuration")
	ErrTransportTrustOriginDenied = errors.New("workloadfed: HTTPS origin is not approved in transportTrust")
	ErrAuthorityLost              = errors.New("workloadfed: caller authority or account eligibility changed before commit")
)

// ExternalIssuer represents one account-scoped IdentityProvider registration
// (WORKLOAD or HUMAN_LOGIN; ADR-0008).
type ExternalIssuer struct {
	ID                    string
	AccountID             string
	Name                  string
	Purpose               Purpose
	Issuer                string
	Profile               Profile
	AssertionAudience     string
	HumanProtocol         HumanProtocol
	OIDCConfig            *OidcConfig
	SAMLConfig            *SamlConfig
	TransportTrust        TransportTrust
	VerificationProfileID string
	State                 IssuerState
	NotAfter              *time.Time
	ETag                  string
	ObjectRevision        int64
	ConfigRevision        int64
	TrustEpoch            int64
	LastTestResult        *TestSummary
	DisabledAt            *time.Time
	RetiredAt             *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// IssuerPolicy is an immutable trust policy version under a WORKLOAD IdentityProvider.
type IssuerPolicy struct {
	ProviderID               string
	Version                  int64
	AccountID                string
	Digest                   string
	TrustMode                TrustMode
	SourceConfig             map[string]any
	TransportTrust           TransportTrust
	VerificationProfileID    string
	AllowedAlgorithms        []string
	MaxJWTLifetimeSeconds    int
	MaxAccessTokenTTLSeconds int
	ClaimRules               map[string]any
	NotAfter                 *time.Time
	ActiveGeneration         int64
	CreatedAt                time.Time
}

// IssuerKey is one verified asymmetric public key belonging to an ExternalIssuer.
type IssuerKey struct {
	ID               string
	ProviderID       string
	KID              string
	ThumbprintSHA256 string
	Algorithm        string
	PublicKeyPEM     string
	NotBefore        *time.Time
	NotAfter         *time.Time
	CreatedAt        time.Time
}

// KeysetSnapshot captures one published generation of public keys for a policy version.
type KeysetSnapshot struct {
	ProviderID     string
	PolicyVersion  int64
	Generation     int64
	ChecksumSHA256 string
	ConfirmedAt    time.Time
	StaleAfter     *time.Time
	Keys           []IssuerKey
	CreatedAt      time.Time
}

// KeyRevocation records an emergency key ban covering all generations by key ID and thumbprint.
type KeyRevocation struct {
	ID               string
	ProviderID       string
	KeyID            string
	ThumbprintSHA256 string
	Reason           string
	RevokedBy        string
	RevokedAt        time.Time
	RetainUntil      time.Time
}

// SubjectBinding maps (provider_id, exact subject) to a FEDERATED PROVIDER_REF SA credential.
type SubjectBinding struct {
	CredentialID       string
	ProviderID         string
	PolicyVersion      int64
	PolicyDigest       string
	AccountID          string
	SvaID              string
	Subject            string
	ProfileConstraints ProfileConstraints
	NotAfter           *time.Time
	ObjectRevision     int64
	CreatedAt          time.Time
}

// SubjectFence records the reassignment iat barrier after a binding is revoked.
type SubjectFence struct {
	ProviderID    string
	Subject       string
	PreviousSvaID string
	MinIAT        time.Time
	RetainUntil   time.Time
	UpdatedAt     time.Time
}

// InvalidationEvent is the versioned invalidation envelope persisted atomically with trust/revocation mutations.
type InvalidationEvent struct {
	Seq            int64
	EventID        string
	Kind           InvalidationKind
	AccountID      string
	ObjectID       string
	ObjectRevision int64
	CommittedAt    time.Time
}

// ChainRef identifies the signed R4 origin embedded in an exchanged access token.
type ChainRef struct {
	Mode          string
	ProviderID    string
	PolicyVersion int64
	SourceKeyID   string
	CredentialID  string
	SvaID         string
	AccountID     string
}

// ExchangeCandidate holds the local provider and public key resolved by (aud, kid).
type ExchangeCandidate struct {
	Provider   ExternalIssuer
	Key        IssuerKey
	KeyRevoked bool
}

// IoriEnrollment records a platform-verified Iori workload enrollment binding
// (cluster_id, account_id, application_id) to its approved provider, policy
// version, live namespace/serviceaccount UIDs, and confirmation expiry
// (06-kubernetes-iori.md, ADR-0005).
type IoriEnrollment struct {
	ClusterID         string
	AccountID         string
	ApplicationID     string
	ProviderID        string
	PolicyVersion     int64
	NamespaceUID      string
	ServiceAccountUID string
	ConfirmedUntil    time.Time
	Revision          int64
	RevokedAt         *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// ExchangeBindingResolution holds all authoritative local state needed to validate
// an exchange after signature verification.
type ExchangeBindingResolution struct {
	Binding           SubjectBinding
	Policy            IssuerPolicy
	Snapshot          KeysetSnapshot
	KeyInSnapshot     bool
	KeyRevoked        bool
	CredentialExpires *time.Time
	DeclaredAudiences []string
	SAEnabled         bool
	Fence             *SubjectFence
	Enrollment        *IoriEnrollment
	DBNow             time.Time
}

// ConfirmExchangeRequest carries the verified exchange facts re-checked on primary PG
// and written atomically to audit_outbox before the minted JWT leaves the service.
type ConfirmExchangeRequest struct {
	AccountID           string
	ProviderID          string
	PolicyVersion       int64
	PolicyDigest        string
	Profile             Profile
	Iori                *IoriConstraints
	KeysetGeneration    int64
	SourceKeyID         string
	SourceKeyThumbprint string
	CredentialID        string
	SvaID               string
	SubjectHash         string
	SubjectIAT          time.Time
	SubjectEXP          time.Time
	MintedJTI           string
	RequestedAudience   string
	IssuedAudience      string
	ExpiresAt           time.Time
	ExternalJTI         string
}

// MaxKeysetPayloadBytes caps inbound JWK Set and MANAGED_PUSH publication payloads.
const MaxKeysetPayloadBytes = 256 << 10

// KeysetStatus summarizes the active snapshot and trust metadata for a policy
// version, used by MANAGED_PUSH controllers and OIDC sync observability.
type KeysetStatus struct {
	ProviderID       string
	AccountID        string
	PolicyVersion    int64
	Issuer           string
	IssuerState      IssuerState
	TrustMode        TrustMode
	SourceConfig     map[string]any
	AllowedAlgs      []string
	ActiveGeneration int64
	ChecksumSHA256   string
	ConfirmedAt      *time.Time
	StaleAfter       *time.Time
	KeyCount         int
}

// OIDCPolicyTarget identifies one active OIDC_JWKS policy eligible for background polling.
type OIDCPolicyTarget struct {
	ProviderID       string
	AccountID        string
	Issuer           string
	PolicyVersion    int64
	PolicyDigest     string
	SourceConfig     map[string]any
	TransportTrust   TransportTrust
	AllowedAlgs      []string
	ActiveGeneration int64
	ChecksumSHA256   string
	StaleAfter       *time.Time
}

// PolicySnapshotMeta captures the latest confirmed snapshot telemetry per policy version.
type PolicySnapshotMeta struct {
	Generation  int64
	ConfirmedAt *time.Time
	StaleAfter  *time.Time
	KeyCount    int
}

// ExternalIssuerDetails bundles an IdentityProvider with its policies, snapshot metadata,
// and registered keys for IdentityProviderService and Account.Get responses.
type ExternalIssuerDetails struct {
	Issuer             ExternalIssuer
	Policies           []IssuerPolicy
	SnapshotsByVersion map[int64]PolicySnapshotMeta
	Keys               []IssuerKey
	RevokedKeyIDs      map[string]bool
	ActiveBindings     int64
	ActiveBindingsBySA map[string]int64
}

// ExternalIssuerCommandKind names the closed set of privileged IdentityProvider
// and compatible Account.Update external_issuer_change commands (ADR-0004/0006/0008).
type ExternalIssuerCommandKind string

const (
	CommandCreateIssuer  ExternalIssuerCommandKind = "create"
	CommandPreparePolicy ExternalIssuerCommandKind = "prepare_policy"
	CommandRevokeKey     ExternalIssuerCommandKind = "revoke_key"
	CommandUpdateConfig  ExternalIssuerCommandKind = "update_config"
	CommandEnableIssuer  ExternalIssuerCommandKind = "enable"
	CommandDisableIssuer ExternalIssuerCommandKind = "disable"
	CommandRetireIssuer  ExternalIssuerCommandKind = "retire"
)

// ExternalIssuerCommandRequest carries a validated privileged IdentityProvider
// command executed atomically alongside its Operation completion, protected-write
// authority re-check, and optional idempotency record (ADR-0006/0008, FR-IAM-23/29).
type ExternalIssuerCommandRequest struct {
	Kind                    ExternalIssuerCommandKind
	AccountID               string
	ActorUserID             string
	OperationID             string
	HasIdempotencyKey       bool
	RequestKey              [32]byte
	RequestDigest           [32]byte
	LegacyRequestDigest     [32]byte
	PreviousCanonicalDigest [32]byte
	AdmitOperation          func(context.Context) error

	// Protected-write re-verification flags enforced inside the primary PG tx
	// after acquiring row locks (kaname#1185, ADR-0008).
	RequireOwnerOrSuperAdmin bool
	RequireOwnerOnly         bool
	VerifyAuthorityInTx      func(ctx context.Context, isAccountOwner bool) error
	VerifyFreshnessInTx      func(ctx context.Context) error
	FromLegacyAccountAPI     bool
	HumanLoginRuntimeEnabled bool

	Issuer       ExternalIssuer
	Policy       IssuerPolicy
	InitialKeys  []IssuerKey
	ProviderID   string
	ExpectedETag string
	KeyID        string
	Reason       string
	RetainPeriod time.Duration
}

// ExternalIssuerCommandOutcome holds the committed result of an IdentityProvider
// management command used to assemble the Operation response payload.
type ExternalIssuerCommandOutcome struct {
	ProviderID        string
	AccountID         string
	Purpose           Purpose
	State             IssuerState
	ETag              string
	ObjectRevision    int64
	ConfigRevision    int64
	TrustEpoch        int64
	AssertionAudience string
	PolicyVersion     int64
	PolicyDigest      string
	RevokedKeyID      string
}

// IssueProviderRefBindingInput specifies an atomic PROVIDER_REF binding creation
// or in-place replacement (when ReplacesKeyID is non-empty).
type IssueProviderRefBindingInput struct {
	CredentialID      domain.SAOAuthClientID
	SvaID             domain.ServiceAccountID
	CreatedByUserID   domain.UserID
	Name              string
	Description       string
	Labels            domain.Labels
	DeclaredAudiences []string
	ExpiresAt         *time.Time
	ProviderID        string
	PolicyVersion     int64
	PolicyDigest      string
	Subject           string
	Constraints       ProfileConstraints
	NotAfter          *time.Time
	ReplacesKeyID     domain.SAOAuthClientID
	Actor             string
}

// ProviderRefBindingSpec carries the validated PROVIDER_REF binding payload
// committed atomically through the enrolled SAKeyIssueWriter (ADR-0005).
type ProviderRefBindingSpec struct {
	ProviderID    string
	PolicyVersion int64
	PolicyDigest  string
	Subject       string
	Constraints   ProfileConstraints
	NotAfter      *time.Time
	ReplacesKeyID domain.SAOAuthClientID
}
