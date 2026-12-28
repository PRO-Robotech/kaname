// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

// ParsePublicKeyPEM parses a PKIX public key PEM and verifies that its key type,
// curve/size, and declared signature algorithm strictly match Kaname's closed allowlist.
func ParsePublicKeyPEM(pemStr, algorithm string) (crypto.PublicKey, error) {
	if !tokenpolicy.AlgorithmAllowed(algorithm) {
		return nil, fmt.Errorf("%w: algorithm %q is not allowed", ErrInvalidArgument, algorithm)
	}
	block, rest := pem.Decode([]byte(pemStr))
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("%w: invalid public key PEM", ErrInvalidArgument)
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%w: unexpected PEM block type %q", ErrInvalidArgument, block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKIX public key: %v", ErrInvalidArgument, err)
	}
	switch algorithm {
	case tokenpolicy.AlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: RS256 requires RSA public key", ErrInvalidArgument)
		}
		if rsaPub.N == nil || rsaPub.N.BitLen() < tokenpolicy.MinRSAModulusBits || rsaPub.E < 3 {
			return nil, fmt.Errorf("%w: RSA modulus below minimum %d bits", ErrInvalidArgument, tokenpolicy.MinRSAModulusBits)
		}
	case tokenpolicy.AlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: ES256 requires ECDSA P-256 public key", ErrInvalidArgument)
		}
	case tokenpolicy.AlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(edPub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: EdDSA requires Ed25519 public key", ErrInvalidArgument)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidArgument, algorithm)
	}
	return pub, nil
}

// JWKThumbprintSHA256 computes the canonical RFC 7638 §3 SHA-256 thumbprint
// (64 lowercase hex characters) of an RSA, EC P-256, or Ed25519 public key.
func JWKThumbprintSHA256(pub crypto.PublicKey) (string, error) {
	var canonical []byte
	var err error
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.E <= 0 {
			return "", fmt.Errorf("%w: invalid RSA public key", ErrInvalidArgument)
		}
		eBytes := big.NewInt(int64(k.E)).Bytes()
		nBytes := k.N.Bytes()
		canonical, err = json.Marshal(struct {
			E   string `json:"e"`
			Kty string `json:"kty"`
			N   string `json:"n"`
		}{
			E:   base64.RawURLEncoding.EncodeToString(eBytes),
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(nBytes),
		})
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return "", fmt.Errorf("%w: unsupported EC public key curve", ErrInvalidArgument)
		}
		raw, berr := k.Bytes()
		if berr != nil || len(raw) != 65 || raw[0] != 0x04 {
			return "", fmt.Errorf("%w: invalid EC P-256 public key", ErrInvalidArgument)
		}
		xBuf := raw[1:33]
		yBuf := raw[33:65]
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{
			Crv: "P-256",
			Kty: "EC",
			X:   base64.RawURLEncoding.EncodeToString(xBuf),
			Y:   base64.RawURLEncoding.EncodeToString(yBuf),
		})
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", fmt.Errorf("%w: invalid Ed25519 public key length", ErrInvalidArgument)
		}
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{
			Crv: "Ed25519",
			Kty: "OKP",
			X:   base64.RawURLEncoding.EncodeToString(k),
		})
	default:
		return "", fmt.Errorf("%w: unsupported public key type %T", ErrInvalidArgument, pub)
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// PinnedKeyDigestItem represents one key pinned inside a PINNED policy's digest.
type PinnedKeyDigestItem struct {
	ThumbprintSHA256 string `json:"thumbprint_sha256"`
	Algorithm        string `json:"algorithm"`
	NotBefore        string `json:"not_before,omitempty"`
	NotAfter         string `json:"not_after,omitempty"`
}

// PinnedKeyDigestItemsFromKeys extracts canonical digest items from a set of
// parsed IssuerKeys for PINNED workload policies (kaname#1185, ADR-0008).
func PinnedKeyDigestItemsFromKeys(keys []IssuerKey) []PinnedKeyDigestItem {
	if len(keys) == 0 {
		return nil
	}
	items := make([]PinnedKeyDigestItem, 0, len(keys))
	for _, k := range keys {
		item := PinnedKeyDigestItem{
			ThumbprintSHA256: k.ThumbprintSHA256,
			Algorithm:        k.Algorithm,
		}
		if k.NotBefore != nil {
			item.NotBefore = k.NotBefore.UTC().Format(time.RFC3339Nano)
		}
		if k.NotAfter != nil {
			item.NotAfter = k.NotAfter.UTC().Format(time.RFC3339Nano)
		}
		items = append(items, item)
	}
	return items
}

// PolicyDigestInput contains the canonical trust boundary fields hashed into policyDigest.
type PolicyDigestInput struct {
	Issuer                   string
	Profile                  Profile
	AssertionAudience        string
	TrustMode                TrustMode
	SourceConfig             map[string]any
	TransportTrust           []TransportTrustDigestItem
	VerificationProfileID    string
	AllowedAlgorithms        []string
	MaxJWTLifetimeSeconds    int
	MaxAccessTokenTTLSeconds int
	ClaimRules               map[string]any
	NotAfter                 *time.Time
	PinnedKeys               []PinnedKeyDigestItem
}

// ComputePolicyDigest computes the deterministic canonical SHA-256 digest
// ("sha256:<64-hex>") of an immutable policy version.
func ComputePolicyDigest(in PolicyDigestInput) (string, error) {
	if strings.TrimSpace(in.Issuer) == "" || strings.TrimSpace(in.AssertionAudience) == "" ||
		!in.Profile.Valid() || !in.TrustMode.Valid() || len(in.AllowedAlgorithms) == 0 {
		return "", fmt.Errorf("%w: incomplete policy digest input", ErrInvalidArgument)
	}
	algs := append([]string(nil), in.AllowedAlgorithms...)
	sort.Strings(algs)
	pinned := append([]PinnedKeyDigestItem(nil), in.PinnedKeys...)
	sort.Slice(pinned, func(i, j int) bool {
		if pinned[i].ThumbprintSHA256 != pinned[j].ThumbprintSHA256 {
			return pinned[i].ThumbprintSHA256 < pinned[j].ThumbprintSHA256
		}
		if pinned[i].Algorithm != pinned[j].Algorithm {
			return pinned[i].Algorithm < pinned[j].Algorithm
		}
		if pinned[i].NotBefore != pinned[j].NotBefore {
			return pinned[i].NotBefore < pinned[j].NotBefore
		}
		return pinned[i].NotAfter < pinned[j].NotAfter
	})
	var trustItems []TransportTrustDigestItem
	if len(in.TransportTrust) > 0 {
		trustItems = make([]TransportTrustDigestItem, 0, len(in.TransportTrust))
		for _, item := range in.TransportTrust {
			thumbs := append([]string(nil), item.CACertificateThumbprintsSHA256...)
			sort.Strings(thumbs)
			trustItems = append(trustItems, TransportTrustDigestItem{
				Origin:                         item.Origin,
				Mode:                           item.Mode,
				CACertificateThumbprintsSHA256: thumbs,
			})
		}
		sort.Slice(trustItems, func(i, j int) bool { return trustItems[i].Origin < trustItems[j].Origin })
	}
	var notAfterStr string
	if in.NotAfter != nil {
		notAfterStr = in.NotAfter.UTC().Format(time.RFC3339Nano)
	}
	srcCfg := in.SourceConfig
	if srcCfg == nil {
		srcCfg = map[string]any{}
	}
	claimRules := in.ClaimRules
	if claimRules == nil {
		claimRules = map[string]any{}
	}
	payload := struct {
		AllowedAlgorithms        []string                   `json:"allowed_algorithms"`
		AssertionAudience        string                     `json:"assertion_audience"`
		ClaimRules               map[string]any             `json:"claim_rules"`
		Issuer                   string                     `json:"issuer"`
		MaxAccessTokenTTLSeconds int                        `json:"max_access_token_ttl_seconds"`
		MaxJWTLifetimeSeconds    int                        `json:"max_jwt_lifetime_seconds"`
		NotAfter                 string                     `json:"not_after,omitempty"`
		PinnedKeys               []PinnedKeyDigestItem      `json:"pinned_keys,omitempty"`
		Profile                  Profile                    `json:"profile"`
		SourceConfig             map[string]any             `json:"source_config"`
		TransportTrust           []TransportTrustDigestItem `json:"transport_trust,omitempty"`
		TrustMode                TrustMode                  `json:"trust_mode"`
		VerificationProfileID    string                     `json:"verification_profile_id,omitempty"`
	}{
		AllowedAlgorithms:        algs,
		AssertionAudience:        in.AssertionAudience,
		ClaimRules:               claimRules,
		Issuer:                   in.Issuer,
		MaxAccessTokenTTLSeconds: in.MaxAccessTokenTTLSeconds,
		MaxJWTLifetimeSeconds:    in.MaxJWTLifetimeSeconds,
		NotAfter:                 notAfterStr,
		PinnedKeys:               pinned,
		Profile:                  in.Profile,
		SourceConfig:             srcCfg,
		TransportTrust:           trustItems,
		TrustMode:                in.TrustMode,
		VerificationProfileID:    strings.TrimSpace(in.VerificationProfileID),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ComputeSnapshotChecksum calculates a deterministic 64-char hex SHA-256 over
// the canonical sorted public key set of a snapshot.
func ComputeSnapshotChecksum(keys []IssuerKey) (string, error) {
	if len(keys) == 0 || len(keys) > MaxKeysPerSnapshot {
		return "", fmt.Errorf("%w: snapshot key count %d out of [1,%d]", ErrInvalidArgument, len(keys), MaxKeysPerSnapshot)
	}
	type item struct {
		KID        string `json:"kid"`
		Thumbprint string `json:"thumbprint"`
		Algorithm  string `json:"algorithm"`
		NotBefore  string `json:"not_before,omitempty"`
		NotAfter   string `json:"not_after,omitempty"`
	}
	items := make([]item, 0, len(keys))
	seenKID := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if strings.TrimSpace(k.KID) == "" || len(k.ThumbprintSHA256) != 64 {
			return "", fmt.Errorf("%w: snapshot key missing kid or thumbprint", ErrInvalidArgument)
		}
		if _, dup := seenKID[k.KID]; dup {
			return "", fmt.Errorf("%w: duplicate kid %q in snapshot", ErrInvalidArgument, k.KID)
		}
		seenKID[k.KID] = struct{}{}
		var nb, na string
		if k.NotBefore != nil {
			nb = k.NotBefore.UTC().Format(time.RFC3339Nano)
		}
		if k.NotAfter != nil {
			na = k.NotAfter.UTC().Format(time.RFC3339Nano)
		}
		items = append(items, item{
			KID:        k.KID,
			Thumbprint: k.ThumbprintSHA256,
			Algorithm:  k.Algorithm,
			NotBefore:  nb,
			NotAfter:   na,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].KID < items[j].KID })
	raw, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// HashSubject returns a non-reversible SHA-256 hex digest of an external subject
// for privacy-safe audit correlation (never logging raw external JWTs).
func HashSubject(providerID, subject string) string {
	sum := sha256.Sum256([]byte(providerID + "\x00" + subject))
	return "sha256:" + hex.EncodeToString(sum[:])
}
