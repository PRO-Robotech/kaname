// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
)

// ExchangeStore provides local-only PostgreSQL reads for R4 subject_token
// verification. No outbound HTTP calls are ever performed on the exchange path.
type ExchangeStore interface {
	ResolveExchangeCandidate(ctx context.Context, assertionAudience, kid string) (ExchangeCandidate, error)
	ResolveBindingForExchange(ctx context.Context, providerID, subject, keyID, thumbprint string) (ExchangeBindingResolution, error)
}

// VerifierConfig configures the R4 RFC 8693 external JWT verifier.
type VerifierConfig struct {
	OwnIssuer         string
	ReservedAudiences []string
	ClockSkew         time.Duration
	Clock             func() time.Time
	Store             ExchangeStore
	Pace              clientassertion.ExchangePace
}

// Verifier validates external workload JWTs (subject_token) against local
// provider snapshots, policy versions, profile claim rules, and reassignment fences.
type Verifier struct {
	ownIssuer    string
	reservedAuds map[string]bool
	clockSkew    time.Duration
	clock        func() time.Time
	store        ExchangeStore
	pace         clientassertion.ExchangePace
}

// NewVerifier constructs a strict R4 subject_token verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if strings.TrimSpace(cfg.OwnIssuer) == "" {
		return nil, fmt.Errorf("%w: own issuer is required", ErrInvalidArgument)
	}
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: exchange store is required", ErrInvalidArgument)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	skew := cfg.ClockSkew
	if skew < 0 {
		return nil, fmt.Errorf("%w: negative clock skew", ErrInvalidArgument)
	}
	if skew == 0 {
		skew = tokenpolicy.ClockSkew
	}
	reserved := make(map[string]bool, len(cfg.ReservedAudiences)+1)
	reserved[cfg.OwnIssuer] = true
	for _, a := range cfg.ReservedAudiences {
		if a != "" {
			reserved[a] = true
		}
	}
	return &Verifier{
		ownIssuer:    cfg.OwnIssuer,
		reservedAuds: reserved,
		clockSkew:    skew,
		clock:        clock,
		store:        cfg.Store,
		pace:         cfg.Pace,
	}, nil
}

// VerifiedExchange carries all cryptographically and policy-verified facts of
// an R4 workload subject_token ready for primary re-confirmation and minting.
type VerifiedExchange struct {
	Outcome           clientassertion.Outcome
	RetryAfter        time.Duration
	Provider          ExternalIssuer
	Policy            IssuerPolicy
	Snapshot          KeysetSnapshot
	Key               IssuerKey
	Binding           SubjectBinding
	DeclaredAudiences []string
	CredentialExpires *time.Time
	SubjectIAT        time.Time
	SubjectEXP        time.Time
	ExternalJTI       string
	NotAfter          time.Time
	EffectiveMaxTTL   time.Duration
}

// VerifySubjectToken validates a compact JWS subject_token against local state
// only. Valid projected JWTs may be presented repeatedly until exp or revocation.
func (v *Verifier) VerifySubjectToken(ctx context.Context, raw string) (VerifiedExchange, error) {
	if raw == "" || len(raw) > MaxSubjectTokenBytes {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token is empty or exceeds size ceiling")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token is not a compact 3-part JWS")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token header base64url invalid")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token payload base64url invalid")
	}

	header, dupHdr, err := decodeStrictJSONObject(headerBytes, MaxJSONDepth)
	if err != nil {
		if dupHdr {
			return refuseExchange(clientassertion.OutcomeDuplicateHeaderMember, "duplicate JSON key in subject_token header")
		}
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token header JSON invalid: %v", err)
	}
	if err := checkForbiddenHeaderParams(header); err != nil {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "%v", err)
	}
	if critRaw, hasCrit := header["crit"]; hasCrit {
		// External workload subject_tokens do not negotiate any critical JWS
		// header extensions; per RFC 7515 §4.1.11 any crit header fails closed.
		_ = critRaw
		return refuseExchange(clientassertion.OutcomeUnsupportedCritical, "unsupported critical header")
	}

	alg, _ := header["alg"].(string)
	if !tokenpolicy.AlgorithmAllowed(alg) {
		return refuseExchange(clientassertion.OutcomeAlgorithmNotAllowed, "subject_token algorithm is not allowed")
	}
	kid, _ := header["kid"].(string)
	if kid == "" || len(kid) > tokenpolicy.KeyIDMaxLen {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token kid is missing or exceeds ceiling")
	}

	claims, dupPay, err := decodeStrictJSONObject(payloadBytes, MaxJSONDepth)
	if err != nil {
		if dupPay {
			return refuseExchange(clientassertion.OutcomeDuplicateHeaderMember, "duplicate JSON key in subject_token payload")
		}
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token payload JSON invalid: %v", err)
	}

	// Single input audience selects the candidate provider unambiguously.
	aud, ok := singleAudience(claims["aud"])
	if !ok {
		return refuseExchange(clientassertion.OutcomeAudienceMismatch, "subject_token must carry exactly one non-empty aud")
	}
	if v.reservedAuds[aud] {
		return refuseExchange(clientassertion.OutcomeAudienceMismatch, "reserved or own audience is forbidden on R4 exchange")
	}
	unverifiedIss, _ := claims["iss"].(string)
	if unverifiedIss == "" {
		return refuseExchange(clientassertion.OutcomeIdentityMismatch, "subject_token iss is required")
	}
	if unverifiedIss == v.ownIssuer {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "Kaname's own issuer is forbidden as an external workload issuer")
	}
	unverifiedSub, _ := claims["sub"].(string)
	if unverifiedSub == "" || len(unverifiedSub) > 512 {
		return refuseExchange(clientassertion.OutcomeIdentityMismatch, "subject_token sub is missing or exceeds bounds")
	}

	if v.pace != nil {
		paceKey := "workloadfed:" + strconv.Itoa(len(aud)) + ":" + aud + ":" + unverifiedSub
		refund, wait, ok, err := v.pace.ReserveContext(ctx, paceKey)
		if err != nil {
			return refuseExchange(clientassertion.OutcomeQuotaUnavailable, "workload exchange quota unavailable")
		}
		if !ok {
			return VerifiedExchange{
				Outcome:    clientassertion.OutcomeClientPaceExceeded,
				RetryAfter: wait,
			}, fmt.Errorf("workloadfed: exchange pace exceeded for claimed workload identity")
		}
		var verified VerifiedExchange
		var verr error
		defer func() {
			if verr != nil {
				refund()
			}
		}()
		verified, verr = v.verifyWithStore(ctx, raw, alg, kid, aud, claims)
		return verified, verr
	}

	return v.verifyWithStore(ctx, raw, alg, kid, aud, claims)
}

func (v *Verifier) verifyWithStore(
	ctx context.Context,
	raw, alg, kid, aud string,
	claims map[string]any,
) (VerifiedExchange, error) {
	// Local-only lookup: (assertion_audience, kid) -> candidate provider & key.
	cand, err := v.store.ResolveExchangeCandidate(ctx, aud, kid)
	if errors.Is(err, ErrUnknownProvider) || errors.Is(err, ErrUnknownKey) {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "unknown external issuer audience or kid")
	}
	if err != nil {
		return refuseExchange(clientassertion.OutcomeRegistryUnavailable, "external issuer store unavailable: %v", err)
	}
	if cand.Provider.State != IssuerStateActive {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "external issuer is not active")
	}
	if cand.KeyRevoked {
		return refuseExchange(clientassertion.OutcomeKeyRevoked, "external issuer key is emergency-revoked")
	}
	if alg != cand.Key.Algorithm {
		return refuseExchange(clientassertion.OutcomeAlgorithmMismatch, "subject_token alg does not match registered key algorithm")
	}
	pub, err := ParsePublicKeyPEM(cand.Key.PublicKeyPEM, cand.Key.Algorithm)
	if err != nil {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "stored external key unusable: %v", err)
	}

	// Verify signature strictly with the registered key-bound algorithm.
	if _, perr := jwt.Parse(raw,
		func(*jwt.Token) (any, error) { return pub, nil },
		jwt.WithValidMethods([]string{cand.Key.Algorithm}),
		jwt.WithoutClaimsValidation(),
	); perr != nil {
		return refuseExchange(clientassertion.OutcomeSignatureMismatch, "subject_token signature failed verification")
	}

	// Re-bind verified iss, aud, and byte-exact sub after signature verification.
	iss, _ := claims["iss"].(string)
	if iss != cand.Provider.Issuer {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "verified iss does not match registered provider issuer")
	}
	verifiedAud, ok := singleAudience(claims["aud"])
	if !ok || verifiedAud != cand.Provider.AssertionAudience {
		return refuseExchange(clientassertion.OutcomeAudienceMismatch, "verified aud does not match registered assertionAudience")
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 512 {
		return refuseExchange(clientassertion.OutcomeIdentityMismatch, "verified sub is missing or exceeds bounds")
	}

	// Validate numeric iat, exp, and optional nbf.
	now := v.clock().UTC()
	iat, ok := numericUnixClaim(claims, "iat")
	if !ok {
		return refuseExchange(clientassertion.OutcomeIssuedAtMissing, "subject_token numeric iat is required")
	}
	exp, ok := numericUnixClaim(claims, "exp")
	if !ok {
		return refuseExchange(clientassertion.OutcomeExpiryMissing, "subject_token numeric exp is required")
	}
	if !exp.After(iat) {
		return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token exp must be after iat")
	}
	if iat.After(now.Add(v.clockSkew)) {
		return refuseExchange(clientassertion.OutcomeIssuedAtInFuture, "subject_token iat is in the future")
	}
	if _, hasNBF := claims["nbf"]; hasNBF {
		nbf, ok := numericUnixClaim(claims, "nbf")
		if !ok || !nbf.Before(exp) {
			return refuseExchange(clientassertion.OutcomeMalformedSerialization, "subject_token nbf must be numeric and before exp")
		}
		if nbf.After(now.Add(v.clockSkew)) {
			return refuseExchange(clientassertion.OutcomeNotYetValid, "subject_token is not yet valid")
		}
	}
	// Inclusive expiry boundary without clock-skew extension of subject.exp.
	if !now.Before(exp) {
		return refuseExchange(clientassertion.OutcomeExpired, "subject_token has expired")
	}

	// Resolve binding, pinned policy version, active snapshot membership, and fence.
	res, err := v.store.ResolveBindingForExchange(ctx, cand.Provider.ID, sub, cand.Key.ID, cand.Key.ThumbprintSHA256)
	if errors.Is(err, ErrUnknownBinding) {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "no active PROVIDER_REF binding for (provider_id, sub)")
	}
	if err != nil {
		return refuseExchange(clientassertion.OutcomeRegistryUnavailable, "binding store unavailable: %v", err)
	}
	if !res.SAEnabled {
		return refuseExchange(clientassertion.OutcomeOwnerNotActive, "target service account is disabled")
	}
	if res.Binding.AccountID != cand.Provider.AccountID || res.Policy.AccountID != cand.Provider.AccountID {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "account mismatch across provider, policy, and binding")
	}
	if res.Policy.Digest != res.Binding.PolicyDigest {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "binding policy digest mismatch")
	}
	if !slices.Contains(res.Policy.AllowedAlgorithms, alg) {
		return refuseExchange(clientassertion.OutcomeAlgorithmMismatch, "algorithm not permitted by agreed policy version")
	}
	if res.KeyRevoked {
		return refuseExchange(clientassertion.OutcomeKeyRevoked, "source key is emergency-revoked")
	}
	if !res.KeyInSnapshot || res.Snapshot.Generation < 1 {
		return refuseExchange(clientassertion.OutcomeIssuerUntrusted, "source key is not in active snapshot of binding policy version")
	}
	if res.Policy.TrustMode != TrustModePinned {
		if res.Snapshot.StaleAfter == nil || !now.Before(*res.Snapshot.StaleAfter) {
			return refuseExchange(clientassertion.OutcomeSnapshotStale, "provider keyset snapshot is stale")
		}
	}
	if cand.Key.NotBefore != nil && now.Before(*cand.Key.NotBefore) {
		return refuseExchange(clientassertion.OutcomeNotYetValid, "source key is not yet valid")
	}

	maxLifetime := time.Duration(res.Policy.MaxJWTLifetimeSeconds) * time.Second
	if maxLifetime <= 0 {
		maxLifetime = DefaultMaxJWTLifetime
	}
	if exp.Sub(iat) > maxLifetime {
		return refuseExchange(clientassertion.OutcomeLifetimeAboveCeiling, "subject_token lifetime exceeds policy limit")
	}

	// Reassignment fence: iat MUST be strictly after fence.min_iat.
	if res.Fence != nil && !iat.After(res.Fence.MinIAT) {
		return refuseExchange(clientassertion.OutcomeReassignmentFenced, "subject_token iat is at or before reassignment fence")
	}

	// Enforce typed profile claims (KUBERNETES, IORI, GITHUB_ACTIONS, GITLAB_CI).
	if err := ValidateProfileClaims(cand.Provider.Profile, res.Binding.ProfileConstraints, sub, claims); err != nil {
		return refuseExchange(clientassertion.OutcomeProfileClaimMismatch, "%v", err)
	}

	// For IORI providers, require an active, non-revoked, unexpired enrollment
	// matching (clusterId, accountId, applicationId, providerId, policyVersion,
	// namespaceUID, serviceAccountUID) and clamp minted exp <= enrollment.ConfirmedUntil.
	var enrollmentDeadline *time.Time
	if cand.Provider.Profile == ProfileIori {
		ic := res.Binding.ProfileConstraints.Iori
		e := res.Enrollment
		if ic == nil || e == nil || e.RevokedAt != nil ||
			e.ClusterID != ic.ClusterID ||
			e.AccountID != cand.Provider.AccountID ||
			e.ApplicationID != ic.ApplicationID ||
			e.ProviderID != cand.Provider.ID ||
			e.PolicyVersion != res.Policy.Version ||
			e.NamespaceUID != ic.NamespaceUID ||
			e.ServiceAccountUID != ic.ServiceAccountUID {
			return refuseExchange(clientassertion.OutcomeProfileClaimMismatch, "missing, revoked, or mismatched IORI workload enrollment")
		}
		if !now.Before(e.ConfirmedUntil) {
			return refuseExchange(clientassertion.OutcomeTrustExpired, "IORI workload enrollment confirmation has expired")
		}
		t := e.ConfirmedUntil.UTC()
		enrollmentDeadline = &t
	}

	// Compute strict minimum not_after across the entire chain.
	notAfter := exp
	for _, limit := range []*time.Time{
		cand.Provider.NotAfter,
		res.Policy.NotAfter,
		cand.Key.NotAfter,
		res.Binding.NotAfter,
		res.CredentialExpires,
		enrollmentDeadline,
	} {
		if limit != nil && limit.UTC().Before(notAfter) {
			notAfter = limit.UTC()
		}
	}
	if !now.Before(notAfter) {
		if res.CredentialExpires != nil && !now.Before(*res.CredentialExpires) {
			return refuseExchange(clientassertion.OutcomeClientExpired, "credential has expired")
		}
		return refuseExchange(clientassertion.OutcomeTrustExpired, "trust chain deadline has elapsed")
	}

	effectiveMaxTTL := MaxWorkloadAccessTokenTTL
	if res.Policy.MaxAccessTokenTTLSeconds > 0 {
		polLimit := time.Duration(res.Policy.MaxAccessTokenTTLSeconds) * time.Second
		if polLimit < effectiveMaxTTL {
			effectiveMaxTTL = polLimit
		}
	}

	extJTI, _ := claims["jti"].(string)
	return VerifiedExchange{
		Outcome:           clientassertion.OutcomeAccepted,
		Provider:          cand.Provider,
		Policy:            res.Policy,
		Snapshot:          res.Snapshot,
		Key:               cand.Key,
		Binding:           res.Binding,
		DeclaredAudiences: res.DeclaredAudiences,
		CredentialExpires: res.CredentialExpires,
		SubjectIAT:        iat,
		SubjectEXP:        exp,
		ExternalJTI:       extJTI,
		NotAfter:          notAfter,
		EffectiveMaxTTL:   effectiveMaxTTL,
	}, nil
}

func refuseExchange(o clientassertion.Outcome, format string, args ...any) (VerifiedExchange, error) {
	return VerifiedExchange{Outcome: o}, fmt.Errorf("workloadfed: "+format, args...)
}

var forbiddenHeaderParams = []string{
	"jwk",
	"jku",
	"x5c",
	"x5u",
	"x5t",
	"x5t#S256",
}

func checkForbiddenHeaderParams(header map[string]any) error {
	for _, name := range forbiddenHeaderParams {
		if _, exists := header[name]; exists {
			return fmt.Errorf("forbidden key header %q", name)
		}
	}
	return nil
}

func singleAudience(raw any) (string, bool) {
	switch v := raw.(type) {
	case string:
		return v, v != ""
	case []any:
		if len(v) != 1 {
			return "", false
		}
		s, ok := v[0].(string)
		return s, ok && s != ""
	default:
		return "", false
	}
}

func toStringSlice(raw any) ([]string, bool) {
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, el := range arr {
		s, ok := el.(string)
		if !ok || s == "" {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func numericUnixClaim(claims map[string]any, key string) (time.Time, bool) {
	v, ok := claims[key]
	if !ok {
		return time.Time{}, false
	}
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return time.Unix(i, 0).UTC(), true
		}
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return time.Time{}, false
		}
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*float64(time.Second))).UTC(), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return time.Time{}, false
		}
		sec, frac := math.Modf(x)
		return time.Unix(int64(sec), int64(frac*float64(time.Second))).UTC(), true
	default:
		return time.Time{}, false
	}
}

// decodeStrictJSONObject parses a JSON object enforcing max nesting depth,
// no duplicate object keys at any depth, and no trailing tokens.
func decodeStrictJSONObject(raw []byte, maxDepth int) (map[string]any, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, false, errors.New("expected JSON object")
	}
	obj, dup, err := parseStrictObject(dec, 1, maxDepth)
	if err != nil {
		return nil, dup, err
	}
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return nil, false, errors.New("trailing JSON data")
	}
	return obj, false, nil
}

func parseStrictObject(dec *json.Decoder, depth, maxDepth int) (map[string]any, bool, error) {
	if depth > maxDepth {
		return nil, false, errors.New("JSON nesting depth exceeded")
	}
	out := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, false, errors.New("expected string object key")
		}
		if _, exists := out[key]; exists {
			return nil, true, fmt.Errorf("duplicate key %q", key)
		}
		val, dup, err := parseStrictValue(dec, depth+1, maxDepth)
		if err != nil {
			return nil, dup, err
		}
		out[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, false, errors.New("expected closing '}'")
	}
	return out, false, nil
}

func parseStrictArray(dec *json.Decoder, depth, maxDepth int) ([]any, bool, error) {
	if depth > maxDepth {
		return nil, false, errors.New("JSON nesting depth exceeded")
	}
	var out []any
	for dec.More() {
		val, dup, err := parseStrictValue(dec, depth+1, maxDepth)
		if err != nil {
			return nil, dup, err
		}
		out = append(out, val)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, false, errors.New("expected closing ']'")
	}
	return out, false, nil
}

func parseStrictValue(dec *json.Decoder, depth, maxDepth int) (any, bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return parseStrictObject(dec, depth, maxDepth)
		case '[':
			return parseStrictArray(dec, depth, maxDepth)
		default:
			return nil, false, fmt.Errorf("unexpected delimiter %q", d)
		}
	}
	return tok, false, nil
}
