// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
)

func TestValidateWorkloadFederationReadiness(t *testing.T) {
	base := func() config.AuthNConfig {
		return config.AuthNConfig{
			TokenSigning: config.TokenSigningConfig{
				Enabled: true,
			},
			ClientToken: config.ClientTokenConfig{
				Enabled:                           true,
				WorkloadFederationExchangeEnabled: true,
			},
			PresentedCredential: config.PresentedCredentialConfig{
				Enabled:            true,
				Audience:           "https://access.example.test",
				RevocationCacheTTL: 2 * time.Second,
			},
		}
	}

	t.Run("disabled flag skips readiness checks", func(t *testing.T) {
		cfg := base()
		cfg.ClientToken.WorkloadFederationExchangeEnabled = false
		cfg.PresentedCredential.RevocationCacheTTL = 30 * time.Second
		require.NoError(t, cfg.ValidateWorkloadFederationReadiness())
	})

	t.Run("valid 2s freshness passes", func(t *testing.T) {
		require.NoError(t, base().ValidateWorkloadFederationReadiness())
	})

	t.Run("30s legacy revocation cache ttl rejected", func(t *testing.T) {
		cfg := base()
		cfg.PresentedCredential.RevocationCacheTTL = 30 * time.Second
		err := cfg.ValidateWorkloadFederationReadiness()
		require.Error(t, err)
		require.Contains(t, err.Error(), "revocation-cache-ttl")
		require.Contains(t, err.Error(), "2s")
	})

	t.Run("3s revocation cache ttl rejected", func(t *testing.T) {
		cfg := base()
		cfg.PresentedCredential.RevocationCacheTTL = 3 * time.Second
		require.Error(t, cfg.ValidateWorkloadFederationReadiness())
	})

	t.Run("client-token disabled rejected", func(t *testing.T) {
		cfg := base()
		cfg.ClientToken.Enabled = false
		err := cfg.ValidateWorkloadFederationReadiness()
		require.Error(t, err)
		require.Contains(t, err.Error(), "authn.client-token.enabled")
	})

	t.Run("token-signing disabled rejected", func(t *testing.T) {
		cfg := base()
		cfg.TokenSigning.Enabled = false
		err := cfg.ValidateWorkloadFederationReadiness()
		require.Error(t, err)
		require.Contains(t, err.Error(), "authn.token-signing.enabled")
	})
}
