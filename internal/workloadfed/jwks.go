// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

const maxRSAModulusBits = 8192

var forbiddenJWKParams = []string{
	"d",
	"p",
	"q",
	"dp",
	"dq",
	"qi",
	"oth",
	"k",
}

// ParseJWKSet strictly parses an external RFC 7517 JWK Set into normalized
// IssuerKey records with SPKI PEM and RFC 7638 SHA-256 thumbprints.
//
// Rejects duplicate JSON keys, nesting depth above MaxJSONDepth, private or
// symmetric key fields, non-"sig" uses, disallowed algorithms, missing or
// duplicate kid values, and snapshots outside [1, MaxKeysPerSnapshot].
func ParseJWKSet(raw []byte, allowedAlgs []string) ([]IssuerKey, error) {
	if len(raw) == 0 || len(raw) > MaxKeysetPayloadBytes {
		return nil, fmt.Errorf("%w: jwks payload size out of bounds", ErrInvalidArgument)
	}
	root, dup, err := decodeStrictJSONObject(raw, MaxJSONDepth)
	if err != nil {
		if dup {
			return nil, fmt.Errorf("%w: duplicate JSON key in jwks", ErrInvalidArgument)
		}
		return nil, fmt.Errorf("%w: invalid jwks JSON: %v", ErrInvalidArgument, err)
	}
	rawKeys, ok := root["keys"].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: jwks missing keys array", ErrInvalidArgument)
	}
	if len(rawKeys) == 0 || len(rawKeys) > MaxKeysPerSnapshot {
		return nil, fmt.Errorf("%w: jwks key count %d out of [1,%d]", ErrInvalidArgument, len(rawKeys), MaxKeysPerSnapshot)
	}

	effectiveAlgs := allowedAlgs
	if len(effectiveAlgs) == 0 {
		effectiveAlgs = tokenpolicy.Algorithms()
	}

	seenKID := make(map[string]struct{}, len(rawKeys))
	out := make([]IssuerKey, 0, len(rawKeys))
	for i, item := range rawKeys {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: jwks keys[%d] is not an object", ErrInvalidArgument, i)
		}
		key, err := parseSingleJWK(obj, effectiveAlgs)
		if err != nil {
			return nil, fmt.Errorf("jwks keys[%d]: %w", i, err)
		}
		if _, exists := seenKID[key.KID]; exists {
			return nil, fmt.Errorf("%w: duplicate kid %q in jwks", ErrInvalidArgument, key.KID)
		}
		seenKID[key.KID] = struct{}{}
		out = append(out, key)
	}
	return out, nil
}

func parseSingleJWK(obj map[string]any, allowedAlgs []string) (IssuerKey, error) {
	for _, secretField := range forbiddenJWKParams {
		if _, present := obj[secretField]; present {
			return IssuerKey{}, fmt.Errorf("%w: private or symmetric JWK parameter %q is forbidden", ErrInvalidArgument, secretField)
		}
	}

	if rawUse, present := obj["use"]; present {
		use, ok := rawUse.(string)
		if !ok || use != "sig" {
			return IssuerKey{}, fmt.Errorf("%w: jwk use must be \"sig\"", ErrInvalidArgument)
		}
	}
	if rawOps, present := obj["key_ops"]; present {
		ops, ok := toStringSlice(rawOps)
		if !ok || len(ops) == 0 {
			return IssuerKey{}, fmt.Errorf("%w: jwk key_ops must be a non-empty string array", ErrInvalidArgument)
		}
		hasVerify := false
		for _, op := range ops {
			switch op {
			case "verify":
				hasVerify = true
			default:
				return IssuerKey{}, fmt.Errorf("%w: jwk key_ops contains non-verify operation %q", ErrInvalidArgument, op)
			}
		}
		if !hasVerify {
			return IssuerKey{}, fmt.Errorf("%w: jwk key_ops must include verify", ErrInvalidArgument)
		}
	}

	kid, ok := obj["kid"].(string)
	if !ok || strings.TrimSpace(kid) == "" || len(kid) > tokenpolicy.KeyIDMaxLen {
		return IssuerKey{}, fmt.Errorf("%w: jwk kid is missing or exceeds ceiling", ErrInvalidArgument)
	}
	alg, ok := obj["alg"].(string)
	if !ok || !tokenpolicy.AlgorithmAllowed(alg) || !slices.Contains(allowedAlgs, alg) {
		return IssuerKey{}, fmt.Errorf("%w: jwk algorithm is missing or not allowed by policy", ErrInvalidArgument)
	}
	kty, ok := obj["kty"].(string)
	if !ok || kty == "" {
		return IssuerKey{}, fmt.Errorf("%w: jwk kty is required", ErrInvalidArgument)
	}

	var pub crypto.PublicKey
	var err error
	switch alg {
	case tokenpolicy.AlgRS256:
		if kty != "RSA" {
			return IssuerKey{}, fmt.Errorf("%w: RS256 requires kty=RSA", ErrInvalidArgument)
		}
		pub, err = parseRSAJWK(obj)
	case tokenpolicy.AlgES256:
		if kty != "EC" {
			return IssuerKey{}, fmt.Errorf("%w: ES256 requires kty=EC", ErrInvalidArgument)
		}
		pub, err = parseECP256JWK(obj)
	case tokenpolicy.AlgEdDSA:
		if kty != "OKP" {
			return IssuerKey{}, fmt.Errorf("%w: EdDSA requires kty=OKP", ErrInvalidArgument)
		}
		pub, err = parseEd25519JWK(obj)
	default:
		return IssuerKey{}, fmt.Errorf("%w: unsupported algorithm", ErrInvalidArgument)
	}
	if err != nil {
		return IssuerKey{}, err
	}

	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return IssuerKey{}, fmt.Errorf("%w: marshal PKIX public key: %v", ErrInvalidArgument, err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if _, err := ParsePublicKeyPEM(pemStr, alg); err != nil {
		return IssuerKey{}, err
	}
	thumb, err := JWKThumbprintSHA256(pub)
	if err != nil {
		return IssuerKey{}, err
	}
	return IssuerKey{
		KID:              kid,
		ThumbprintSHA256: thumb,
		Algorithm:        alg,
		PublicKeyPEM:     pemStr,
	}, nil
}

func parseRSAJWK(obj map[string]any) (*rsa.PublicKey, error) {
	nRaw, ok := obj["n"].(string)
	if !ok || nRaw == "" {
		return nil, fmt.Errorf("%w: RSA JWK missing n", ErrInvalidArgument)
	}
	eRaw, ok := obj["e"].(string)
	if !ok || eRaw == "" {
		return nil, fmt.Errorf("%w: RSA JWK missing e", ErrInvalidArgument)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(nRaw)
	if err != nil || len(nBytes) == 0 {
		return nil, fmt.Errorf("%w: invalid RSA JWK n encoding", ErrInvalidArgument)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eRaw)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, fmt.Errorf("%w: invalid RSA JWK e encoding", ErrInvalidArgument)
	}
	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, fmt.Errorf("%w: RSA JWK exponent overflow", ErrInvalidArgument)
	}
	e := int(eBig.Int64())
	if n.BitLen() < tokenpolicy.MinRSAModulusBits || n.BitLen() > maxRSAModulusBits {
		return nil, fmt.Errorf("%w: RSA modulus bits %d out of [%d,%d]", ErrInvalidArgument, n.BitLen(), tokenpolicy.MinRSAModulusBits, maxRSAModulusBits)
	}
	if e < 3 || e%2 == 0 {
		return nil, fmt.Errorf("%w: RSA exponent must be an odd integer >= 3", ErrInvalidArgument)
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func parseECP256JWK(obj map[string]any) (*ecdsa.PublicKey, error) {
	crv, ok := obj["crv"].(string)
	if !ok || crv != "P-256" {
		return nil, fmt.Errorf("%w: EC JWK crv must be P-256", ErrInvalidArgument)
	}
	xRaw, ok := obj["x"].(string)
	if !ok || xRaw == "" {
		return nil, fmt.Errorf("%w: EC JWK missing x", ErrInvalidArgument)
	}
	yRaw, ok := obj["y"].(string)
	if !ok || yRaw == "" {
		return nil, fmt.Errorf("%w: EC JWK missing y", ErrInvalidArgument)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(xRaw)
	if err != nil || len(xBytes) != 32 {
		return nil, fmt.Errorf("%w: EC P-256 JWK x must decode to 32 bytes", ErrInvalidArgument)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yRaw)
	if err != nil || len(yBytes) != 32 {
		return nil, fmt.Errorf("%w: EC P-256 JWK y must decode to 32 bytes", ErrInvalidArgument)
	}
	uncompressed := make([]byte, 1+32+32)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xBytes)
	copy(uncompressed[33:65], yBytes)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, fmt.Errorf("%w: EC P-256 point is not on curve", ErrInvalidArgument)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

func parseEd25519JWK(obj map[string]any) (ed25519.PublicKey, error) {
	crv, ok := obj["crv"].(string)
	if !ok || crv != "Ed25519" {
		return nil, fmt.Errorf("%w: OKP JWK crv must be Ed25519", ErrInvalidArgument)
	}
	xRaw, ok := obj["x"].(string)
	if !ok || xRaw == "" {
		return nil, fmt.Errorf("%w: OKP JWK missing x", ErrInvalidArgument)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(xRaw)
	if err != nil || len(xBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 JWK x must decode to 32 bytes", ErrInvalidArgument)
	}
	return ed25519.PublicKey(xBytes), nil
}

// PublicKeyToJWK converts an RSA, EC P-256, or Ed25519 public key into a
// canonical RFC 7517 public JWK object with use="sig".
func PublicKeyToJWK(kid, alg string, pub crypto.PublicKey) (map[string]any, error) {
	if strings.TrimSpace(kid) == "" || !tokenpolicy.AlgorithmAllowed(alg) {
		return nil, fmt.Errorf("%w: kid and allowed algorithm are required", ErrInvalidArgument)
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if alg != tokenpolicy.AlgRS256 || k == nil || k.N == nil || k.E < 3 {
			return nil, fmt.Errorf("%w: invalid RSA public key for %q", ErrInvalidArgument, alg)
		}
		return map[string]any{
			"kty": "RSA",
			"use": "sig",
			"alg": alg,
			"kid": kid,
			"n":   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}, nil
	case *ecdsa.PublicKey:
		if alg != tokenpolicy.AlgES256 || k == nil || k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: invalid EC P-256 public key for %q", ErrInvalidArgument, alg)
		}
		raw, berr := k.Bytes()
		if berr != nil || len(raw) != 65 || raw[0] != 0x04 {
			return nil, fmt.Errorf("%w: invalid EC P-256 public key for %q", ErrInvalidArgument, alg)
		}
		xBuf := raw[1:33]
		yBuf := raw[33:65]
		return map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"use": "sig",
			"alg": alg,
			"kid": kid,
			"x":   base64.RawURLEncoding.EncodeToString(xBuf),
			"y":   base64.RawURLEncoding.EncodeToString(yBuf),
		}, nil
	case ed25519.PublicKey:
		if alg != tokenpolicy.AlgEdDSA || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 public key for %q", ErrInvalidArgument, alg)
		}
		return map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"use": "sig",
			"alg": alg,
			"kid": kid,
			"x":   base64.RawURLEncoding.EncodeToString(k),
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported public key type %T", ErrInvalidArgument, pub)
	}
}
