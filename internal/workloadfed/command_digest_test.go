// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"testing"
	"time"
)

func TestComputeCommandDigest_CanonicalEquivalenceAndSensitivity(t *testing.T) {
	exp := time.Date(2027, 12, 18, 0, 0, 0, 0, time.UTC)
	expInOffset := exp.In(time.FixedZone("UTC+3", 3*3600))

	reqA := ExternalIssuerCommandRequest{
		Kind:      CommandCreateIssuer,
		AccountID: "acc0123456789abcdef0",
		Issuer: ExternalIssuer{
			Name:     "prod-eu",
			Purpose:  PurposeWorkload,
			Issuer:   "https://oidc.example",
			Profile:  ProfileKubernetes,
			NotAfter: &exp,
		},
		Policy: IssuerPolicy{
			TrustMode:                TrustModePinned,
			AllowedAlgorithms:        []string{"EdDSA"},
			MaxJWTLifetimeSeconds:    3600,
			MaxAccessTokenTTLSeconds: 300,
			NotAfter:                 &exp,
		},
		InitialKeys: []IssuerKey{
			{KID: "k2", Algorithm: "EdDSA", PublicKeyPEM: "PEM-2"},
			{KID: "k1", Algorithm: "EdDSA", PublicKeyPEM: "PEM-1"},
		},
	}
	reqB := ExternalIssuerCommandRequest{
		Kind:                 CommandCreateIssuer,
		AccountID:            " acc0123456789abcdef0 ",
		FromLegacyAccountAPI: true,
		Issuer: ExternalIssuer{
			Name:     " prod-eu ",
			Purpose:  PurposeWorkload,
			Issuer:   "https://oidc.example",
			Profile:  ProfileKubernetes,
			NotAfter: &expInOffset,
		},
		Policy: IssuerPolicy{
			TrustMode:                TrustModePinned,
			SourceConfig:             map[string]any{},
			AllowedAlgorithms:        []string{"EdDSA"},
			MaxJWTLifetimeSeconds:    3600,
			MaxAccessTokenTTLSeconds: 300,
			NotAfter:                 &expInOffset,
		},
		InitialKeys: []IssuerKey{
			{KID: "k1", Algorithm: "EdDSA", PublicKeyPEM: "PEM-1"},
			{KID: "k2", Algorithm: "EdDSA", PublicKeyPEM: "PEM-2"},
		},
	}

	dA, err := ComputeCommandDigest(reqA)
	if err != nil {
		t.Fatalf("ComputeCommandDigest(A): %v", err)
	}
	dB, err := ComputeCommandDigest(reqB)
	if err != nil {
		t.Fatalf("ComputeCommandDigest(B): %v", err)
	}
	if dA != dB {
		t.Fatalf("semantically identical commands must yield identical digest: %x != %x", dA, dB)
	}

	// Mutating any semantic field MUST change the digest.
	reqDiff := reqA
	reqDiff.Issuer.Name = "prod-us"
	dDiff, err := ComputeCommandDigest(reqDiff)
	if err != nil {
		t.Fatalf("ComputeCommandDigest(diff): %v", err)
	}
	if dA == dDiff {
		t.Fatalf("modified command name must change digest")
	}

	// Disable via IdentityProviderService vs Account.Update must share the exact digest.
	dis1, err := ComputeCommandDigest(ExternalIssuerCommandRequest{
		Kind: CommandDisableIssuer, AccountID: "acc1", ProviderID: "wip_1", ExpectedETag: "v2",
	})
	if err != nil {
		t.Fatalf("dis1: %v", err)
	}
	dis2, err := ComputeCommandDigest(ExternalIssuerCommandRequest{
		Kind: CommandDisableIssuer, AccountID: "acc1", ProviderID: "wip_1", ExpectedETag: "v2", FromLegacyAccountAPI: true,
	})
	if err != nil {
		t.Fatalf("dis2: %v", err)
	}
	if dis1 != dis2 {
		t.Fatalf("equivalent disable across IdentityProviderService and Account must share digest")
	}
}
