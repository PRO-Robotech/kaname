// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

func encodePubPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestParsePublicKeyAndThumbprint(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecPEM := encodePubPEM(t, &ecKey.PublicKey)

	pubEC, err := ParsePublicKeyPEM(ecPEM, tokenpolicy.AlgES256)
	require.NoError(t, err)
	thEC, err := JWKThumbprintSHA256(pubEC)
	require.NoError(t, err)
	require.Len(t, thEC, 64)

	// Algorithm mismatch must fail.
	_, err = ParsePublicKeyPEM(ecPEM, tokenpolicy.AlgRS256)
	require.Error(t, err)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edPEM := encodePubPEM(t, edPub)
	pubEd, err := ParsePublicKeyPEM(edPEM, tokenpolicy.AlgEdDSA)
	require.NoError(t, err)
	thEd, err := JWKThumbprintSHA256(pubEd)
	require.NoError(t, err)
	require.Len(t, thEd, 64)
	require.NotEqual(t, thEC, thEd)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPEM := encodePubPEM(t, &rsaKey.PublicKey)
	pubRSA, err := ParsePublicKeyPEM(rsaPEM, tokenpolicy.AlgRS256)
	require.NoError(t, err)
	thRSA, err := JWKThumbprintSHA256(pubRSA)
	require.NoError(t, err)
	require.Len(t, thRSA, 64)

	// RSA below 2048 bits must fail.
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	_, err = ParsePublicKeyPEM(encodePubPEM(t, &smallRSA.PublicKey), tokenpolicy.AlgRS256)
	require.Error(t, err)
}

func TestComputePolicyDigestDeterminism(t *testing.T) {
	exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	d1, err := ComputePolicyDigest(PolicyDigestInput{
		Issuer:                   "https://oidc.cluster.example/c1",
		Profile:                  ProfileKubernetes,
		AssertionAudience:        "https://kaname.example/r4/wip_1",
		TrustMode:                TrustModePinned,
		AllowedAlgorithms:        []string{"RS256", "ES256"},
		MaxJWTLifetimeSeconds:    3600,
		MaxAccessTokenTTLSeconds: 300,
		NotAfter:                 &exp,
		PinnedKeys: []PinnedKeyDigestItem{
			{ThumbprintSHA256: "bbbb", Algorithm: "ES256"},
			{ThumbprintSHA256: "aaaa", Algorithm: "RS256"},
		},
	})
	require.NoError(t, err)

	// Reordered algorithms & pinned keys must produce identical canonical digest.
	d2, err := ComputePolicyDigest(PolicyDigestInput{
		Issuer:                   "https://oidc.cluster.example/c1",
		Profile:                  ProfileKubernetes,
		AssertionAudience:        "https://kaname.example/r4/wip_1",
		TrustMode:                TrustModePinned,
		AllowedAlgorithms:        []string{"ES256", "RS256"},
		MaxJWTLifetimeSeconds:    3600,
		MaxAccessTokenTTLSeconds: 300,
		NotAfter:                 &exp,
		PinnedKeys: []PinnedKeyDigestItem{
			{ThumbprintSHA256: "aaaa", Algorithm: "RS256"},
			{ThumbprintSHA256: "bbbb", Algorithm: "ES256"},
		},
	})
	require.NoError(t, err)
	require.Equal(t, d1, d2)
}

func TestValidateProfileClaims(t *testing.T) {
	t.Run("kubernetes", func(t *testing.T) {
		c := ProfileConstraints{Kubernetes: &KubernetesConstraints{Namespace: "payments", ServiceAccountName: "backend", ServiceAccountUID: "uid-1"}}
		claims := map[string]any{
			"kubernetes.io": map[string]any{
				"namespace":      "payments",
				"serviceaccount": map[string]any{"name": "backend", "uid": "uid-1"},
			},
		}
		require.NoError(t, ValidateProfileClaims(ProfileKubernetes, c, "system:serviceaccount:payments:backend", claims))
		require.ErrorIs(t, ValidateProfileClaims(ProfileKubernetes, c, "system:serviceaccount:other:backend", claims), ErrInvalidProfileClaims)
	})

	t.Run("iori", func(t *testing.T) {
		c := ProfileConstraints{Iori: &IoriConstraints{
			ClusterID:         "cls-1",
			AccountID:         "acc-1",
			ApplicationID:     "app-1",
			NamespaceUID:      "ns-uid-1",
			ServiceAccountUID: "sa-uid-1",
		}}
		claims := map[string]any{
			"iori_cluster_id":    "cls-1",
			"iori_namespace_uid": "ns-uid-1",
			"kubernetes.io": map[string]any{
				"namespace":      "acc-1",
				"serviceaccount": map[string]any{"name": "app-1", "uid": "sa-uid-1"},
			},
		}
		require.NoError(t, ValidateProfileClaims(ProfileIori, c, "system:serviceaccount:acc-1:app-1", claims))

		// Changed SA UID must fail.
		claimsBadUID := map[string]any{
			"iori_cluster_id":    "cls-1",
			"iori_namespace_uid": "ns-uid-1",
			"kubernetes.io": map[string]any{
				"namespace":      "acc-1",
				"serviceaccount": map[string]any{"name": "app-1", "uid": "sa-uid-2"},
			},
		}
		require.ErrorIs(t, ValidateProfileClaims(ProfileIori, c, "system:serviceaccount:acc-1:app-1", claimsBadUID), ErrInvalidProfileClaims)
	})

	t.Run("github actions", func(t *testing.T) {
		c := ProfileConstraints{GitHubActions: &GitHubActionsConstraints{
			RepositoryOwnerID:       "1001",
			RepositoryID:            "2002",
			AllowedRefs:             []string{"refs/heads/main"},
			RequireReusableWorkflow: true,
			AllowedJobWorkflowRefs:  []string{"PRO-Robotech/ci/.github/workflows/deploy.yml@refs/heads/main"},
		}}
		okClaims := map[string]any{
			"repository_owner_id": "1001",
			"repository_id":       "2002",
			"ref":                 "refs/heads/main",
			"job_workflow_ref":    "PRO-Robotech/ci/.github/workflows/deploy.yml@refs/heads/main",
		}
		require.NoError(t, ValidateProfileClaims(ProfileGitHubActions, c, "repo:PRO-Robotech/kaname:ref:refs/heads/main", okClaims))

		badOwner := map[string]any{
			"repository_owner_id": "9999",
			"repository_id":       "2002",
			"ref":                 "refs/heads/main",
			"job_workflow_ref":    "PRO-Robotech/ci/.github/workflows/deploy.yml@refs/heads/main",
		}
		require.ErrorIs(t, ValidateProfileClaims(ProfileGitHubActions, c, "repo:PRO-Robotech/kaname:ref:refs/heads/main", badOwner), ErrInvalidProfileClaims)
	})

	t.Run("gitlab ci", func(t *testing.T) {
		c := ProfileConstraints{GitLabCI: &GitLabCIConstraints{
			JobProjectID:           "42",
			AllowedRefs:            []string{"main"},
			AllowedRefTypes:        []string{"branch"},
			AllowedPipelineSources: []string{"push", "web"},
			RequireRefProtected:    true,
		}}
		okClaims := map[string]any{
			"job_project_id":  "42",
			"ref":             "main",
			"ref_type":        "branch",
			"pipeline_source": "push",
			"ref_protected":   "true",
		}
		require.NoError(t, ValidateProfileClaims(ProfileGitLabCI, c, "project_path:org/repo:ref_type:branch:ref:main", okClaims))

		unprotected := map[string]any{
			"job_project_id":  "42",
			"ref":             "main",
			"ref_type":        "branch",
			"pipeline_source": "push",
			"ref_protected":   "false",
		}
		require.ErrorIs(t, ValidateProfileClaims(ProfileGitLabCI, c, "project_path:org/repo:ref_type:branch:ref:main", unprotected), ErrInvalidProfileClaims)
	})
}
