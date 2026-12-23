// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenrevocation_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func TestRevoked_FederationR4ChainEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	validR4Claims := func() map[string]any {
		return map[string]any{
			"sub":                               "sva_01",
			"iat":                               float64(now.Unix()),
			domain.ClaimSAKeyID:                 "soc_01",
			domain.ClaimAccountID:               "acc_01",
			domain.ClaimFederationMode:          workloadfed.ModeR4ProviderRef,
			domain.ClaimFederationProviderID:    "wip_01",
			domain.ClaimFederationPolicyVersion: float64(2),
			domain.ClaimFederationSourceKeyID:   "wik_01",
		}
	}

	t.Run("active R4 chain is allowed", func(t *testing.T) {
		r := &stubReader{enabledOwner: "sva_01", fedActive: map[string]bool{"soc_01": true}}
		revoked, err := tokenrevocation.Revoked(context.Background(), r, claims(validR4Claims()))
		require.NoError(t, err)
		require.False(t, revoked)
		require.Len(t, r.fedAsked, 1)
		require.Equal(t, workloadfed.ChainRef{
			Mode:          workloadfed.ModeR4ProviderRef,
			ProviderID:    "wip_01",
			PolicyVersion: 2,
			SourceKeyID:   "wik_01",
			CredentialID:  "soc_01",
			SvaID:         "sva_01",
			AccountID:     "acc_01",
		}, r.fedAsked[0])
	})

	t.Run("inactive R4 chain revokes token while sibling remains active", func(t *testing.T) {
		r := &stubReader{enabledOwner: "sva_01", fedActive: map[string]bool{"soc_01": false, "soc_02": true}}
		rev1, err := tokenrevocation.Revoked(context.Background(), r, claims(validR4Claims()))
		require.NoError(t, err)
		require.True(t, rev1)

		c2 := validR4Claims()
		c2[domain.ClaimSAKeyID] = "soc_02"
		rev2, err := tokenrevocation.Revoked(context.Background(), r, claims(c2))
		require.NoError(t, err)
		require.False(t, rev2)
	})

	t.Run("unknown mode or missing required R4 claims fail closed", func(t *testing.T) {
		r := &stubReader{enabledOwner: "sva_01", fedActive: map[string]bool{"soc_01": true}}
		for _, mutate := range []func(map[string]any){
			func(m map[string]any) { m[domain.ClaimFederationMode] = "unknown_mode" },
			func(m map[string]any) { delete(m, domain.ClaimFederationProviderID) },
			func(m map[string]any) { delete(m, domain.ClaimFederationPolicyVersion) },
			func(m map[string]any) { m[domain.ClaimFederationPolicyVersion] = float64(0) },
			func(m map[string]any) { delete(m, domain.ClaimFederationSourceKeyID) },
			func(m map[string]any) { delete(m, domain.ClaimAccountID) },
			func(m map[string]any) { delete(m, domain.ClaimSAKeyID) },
		} {
			m := validR4Claims()
			mutate(m)
			revoked, err := tokenrevocation.Revoked(context.Background(), r, claims(m))
			require.NoError(t, err)
			require.True(t, revoked)
		}
	})

	t.Run("store error returns unavailable third outcome", func(t *testing.T) {
		r := &stubReader{enabledOwner: "sva_01", fedErr: errors.New("primary pg unreachable")}
		revoked, err := tokenrevocation.Revoked(context.Background(), r, claims(validR4Claims()))
		require.Error(t, err)
		require.False(t, revoked)
	})
}
