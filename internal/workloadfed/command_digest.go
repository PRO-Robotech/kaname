// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

type canonicalCommandDigestDoc struct {
	Kind         string                   `json:"kind"`
	AccountID    string                   `json:"account_id"`
	ProviderID   string                   `json:"provider_id,omitempty"`
	ExpectedETag string                   `json:"expected_etag,omitempty"`
	KeyID        string                   `json:"key_id,omitempty"`
	Reason       string                   `json:"reason,omitempty"`
	Issuer       *canonicalIssuerDigest   `json:"issuer,omitempty"`
	Policy       *canonicalPolicyDigest   `json:"policy,omitempty"`
	InitialKeys  []canonicalKeyDigestItem `json:"initial_keys,omitempty"`
}

type canonicalIssuerDigest struct {
	Name                  string                       `json:"name,omitempty"`
	Purpose               string                       `json:"purpose,omitempty"`
	Issuer                string                       `json:"issuer,omitempty"`
	Profile               string                       `json:"profile,omitempty"`
	HumanProtocol         string                       `json:"human_protocol,omitempty"`
	VerificationProfileID string                       `json:"verification_profile_id,omitempty"`
	NotAfter              string                       `json:"not_after,omitempty"`
	TransportTrust        []canonicalTrustOriginDigest `json:"transport_trust,omitempty"`
	OIDC                  *canonicalOidcDigest         `json:"oidc,omitempty"`
	SAML                  *canonicalSamlDigest         `json:"saml,omitempty"`
}

type canonicalTrustOriginDigest struct {
	Origin            string   `json:"origin"`
	Mode              string   `json:"mode"`
	CACertificatesPEM []string `json:"ca_certificates_pem,omitempty"`
}

type canonicalOidcDigest struct {
	Issuer          string   `json:"issuer"`
	ClientID        string   `json:"client_id"`
	ClientSecretRef string   `json:"client_secret_ref,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	DiscoveryURL    string   `json:"discovery_url,omitempty"`
}

type canonicalSamlDigest struct {
	EntityID     string `json:"entity_id"`
	MetadataRef  string `json:"metadata_ref,omitempty"`
	MetadataURL  string `json:"metadata_url,omitempty"`
	NameIDFormat string `json:"name_id_format,omitempty"`
}

type canonicalPolicyDigest struct {
	TrustMode                string                       `json:"trust_mode,omitempty"`
	SourceConfig             map[string]string            `json:"source_config,omitempty"`
	TransportTrust           []canonicalTrustOriginDigest `json:"transport_trust,omitempty"`
	VerificationProfileID    string                       `json:"verification_profile_id,omitempty"`
	AllowedAlgorithms        []string                     `json:"allowed_algorithms,omitempty"`
	MaxJWTLifetimeSeconds    int                          `json:"max_jwt_lifetime_seconds,omitempty"`
	MaxAccessTokenTTLSeconds int                          `json:"max_access_token_ttl_seconds,omitempty"`
	NotAfter                 string                       `json:"not_after,omitempty"`
}

type canonicalKeyDigestItem struct {
	KID          string `json:"kid"`
	Algorithm    string `json:"algorithm"`
	PublicKeyPEM string `json:"public_key_pem"`
	NotBefore    string `json:"not_before,omitempty"`
	NotAfter     string `json:"not_after,omitempty"`
}

func formatCanonicalTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func canonicalTrustOrigins(t TransportTrust) []canonicalTrustOriginDigest {
	if len(t.Origins) == 0 {
		return nil
	}
	out := make([]canonicalTrustOriginDigest, 0, len(t.Origins))
	for _, o := range t.Origins {
		pems := make([]string, 0, len(o.CACertificatesPEM))
		for _, p := range o.CACertificatesPEM {
			if tr := strings.TrimSpace(p); tr != "" {
				pems = append(pems, tr)
			}
		}
		sort.Strings(pems)
		out = append(out, canonicalTrustOriginDigest{
			Origin:            strings.TrimSpace(o.Origin),
			Mode:              strings.TrimSpace(string(o.Mode)),
			CACertificatesPEM: pems,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Origin != out[j].Origin {
			return out[i].Origin < out[j].Origin
		}
		return out[i].Mode < out[j].Mode
	})
	return out
}

func canonicalStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, strings.TrimSpace(v))
	}
	return out
}

func canonicalSourceConfig(in map[string]any) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		out[key] = strings.TrimSpace(fmt.Sprint(v))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func canonicalKeys(keys []IssuerKey) []canonicalKeyDigestItem {
	if len(keys) == 0 {
		return nil
	}
	out := make([]canonicalKeyDigestItem, 0, len(keys))
	for _, k := range keys {
		out = append(out, canonicalKeyDigestItem{
			KID:          strings.TrimSpace(k.KID),
			Algorithm:    strings.TrimSpace(k.Algorithm),
			PublicKeyPEM: strings.TrimSpace(k.PublicKeyPEM),
			NotBefore:    formatCanonicalTime(k.NotBefore),
			NotAfter:     formatCanonicalTime(k.NotAfter),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].KID != out[j].KID {
			return out[i].KID < out[j].KID
		}
		if out[i].Algorithm != out[j].Algorithm {
			return out[i].Algorithm < out[j].Algorithm
		}
		return out[i].PublicKeyPEM < out[j].PublicKeyPEM
	})
	return out
}

// ComputeCommandDigest computes a deterministic SHA-256 semantic digest for an
// IdentityProvider / Account.Update external_issuer_change command so both API
// surfaces share one canonical idempotency digest (ADR-0009, FR-IAM-34).
func ComputeCommandDigest(req ExternalIssuerCommandRequest) ([32]byte, error) {
	doc := canonicalCommandDigestDoc{
		Kind:         strings.TrimSpace(string(req.Kind)),
		AccountID:    strings.TrimSpace(req.AccountID),
		ProviderID:   strings.TrimSpace(req.ProviderID),
		ExpectedETag: strings.TrimSpace(req.ExpectedETag),
		KeyID:        strings.TrimSpace(req.KeyID),
		Reason:       strings.TrimSpace(req.Reason),
	}

	switch req.Kind {
	case CommandCreateIssuer, CommandUpdateConfig:
		iss := &canonicalIssuerDigest{
			Name:                  strings.TrimSpace(req.Issuer.Name),
			Purpose:               strings.TrimSpace(string(req.Issuer.Purpose)),
			Issuer:                strings.TrimSpace(req.Issuer.Issuer),
			Profile:               strings.TrimSpace(string(req.Issuer.Profile)),
			HumanProtocol:         strings.TrimSpace(string(req.Issuer.HumanProtocol)),
			VerificationProfileID: strings.TrimSpace(req.Issuer.VerificationProfileID),
			NotAfter:              formatCanonicalTime(req.Issuer.NotAfter),
			TransportTrust:        canonicalTrustOrigins(req.Issuer.TransportTrust),
		}
		if req.Issuer.OIDCConfig != nil {
			iss.OIDC = &canonicalOidcDigest{
				Issuer:          strings.TrimSpace(req.Issuer.OIDCConfig.Issuer),
				ClientID:        strings.TrimSpace(req.Issuer.OIDCConfig.ClientID),
				ClientSecretRef: strings.TrimSpace(req.Issuer.OIDCConfig.ClientSecretRef),
				Scopes:          canonicalStringSlice(req.Issuer.OIDCConfig.Scopes),
				DiscoveryURL:    strings.TrimSpace(req.Issuer.OIDCConfig.DiscoveryURL),
			}
		}
		if req.Issuer.SAMLConfig != nil {
			iss.SAML = &canonicalSamlDigest{
				EntityID:     strings.TrimSpace(req.Issuer.SAMLConfig.EntityID),
				MetadataRef:  strings.TrimSpace(req.Issuer.SAMLConfig.MetadataRef),
				MetadataURL:  strings.TrimSpace(req.Issuer.SAMLConfig.MetadataURL),
				NameIDFormat: strings.TrimSpace(req.Issuer.SAMLConfig.NameIDFormat),
			}
		}
		doc.Issuer = iss
	}

	switch req.Kind {
	case CommandCreateIssuer:
		if req.Issuer.Purpose == PurposeWorkload {
			doc.Policy = &canonicalPolicyDigest{
				TrustMode:                strings.TrimSpace(string(req.Policy.TrustMode)),
				SourceConfig:             canonicalSourceConfig(req.Policy.SourceConfig),
				TransportTrust:           canonicalTrustOrigins(req.Policy.TransportTrust),
				VerificationProfileID:    strings.TrimSpace(req.Policy.VerificationProfileID),
				AllowedAlgorithms:        canonicalStringSlice(req.Policy.AllowedAlgorithms),
				MaxJWTLifetimeSeconds:    req.Policy.MaxJWTLifetimeSeconds,
				MaxAccessTokenTTLSeconds: req.Policy.MaxAccessTokenTTLSeconds,
				NotAfter:                 formatCanonicalTime(req.Policy.NotAfter),
			}
			doc.InitialKeys = canonicalKeys(req.InitialKeys)
		}
	case CommandPreparePolicy:
		doc.Policy = &canonicalPolicyDigest{
			TrustMode:                strings.TrimSpace(string(req.Policy.TrustMode)),
			SourceConfig:             canonicalSourceConfig(req.Policy.SourceConfig),
			TransportTrust:           canonicalTrustOrigins(req.Policy.TransportTrust),
			VerificationProfileID:    strings.TrimSpace(req.Policy.VerificationProfileID),
			AllowedAlgorithms:        canonicalStringSlice(req.Policy.AllowedAlgorithms),
			MaxJWTLifetimeSeconds:    req.Policy.MaxJWTLifetimeSeconds,
			MaxAccessTokenTTLSeconds: req.Policy.MaxAccessTokenTTLSeconds,
			NotAfter:                 formatCanonicalTime(req.Policy.NotAfter),
		}
		doc.InitialKeys = canonicalKeys(req.InitialKeys)
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("kaname.r4.command_digest.v1:"))
	_, _ = h.Write(raw)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func (req ExternalIssuerCommandRequest) MatchesRequestDigest(saved [32]byte, sameSurface bool) bool {
	return (req.RequestDigest != [32]byte{} && saved == req.RequestDigest) ||
		(req.LegacyRequestDigest != [32]byte{} && saved == req.LegacyRequestDigest) ||
		(sameSurface && req.PreviousCanonicalDigest != [32]byte{} && saved == req.PreviousCanonicalDigest)
}
