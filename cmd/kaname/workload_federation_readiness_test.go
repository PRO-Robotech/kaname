// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
)

func TestValidateWorkloadFederationRuntimeReadiness(t *testing.T) {
	cfg := config.Config{
		AuthN: config.AuthNConfig{
			TokenSigning: config.TokenSigningConfig{Enabled: true},
			ClientToken: config.ClientTokenConfig{
				Enabled:                           true,
				WorkloadFederationExchangeEnabled: true,
			},
			PresentedCredential: config.PresentedCredentialConfig{
				Enabled:            true,
				Audience:           "https://access.example.test",
				RevocationCacheTTL: 2 * time.Second,
			},
		},
	}

	require.NoError(t, validateWorkloadFederationRuntimeReadiness(cfg, true, 2*time.Second))

	// Missing trust management store (kaname#1185) must block grant and discovery.
	err := validateWorkloadFederationRuntimeReadiness(cfg, false, 2*time.Second)
	require.Error(t, err)
	require.Contains(t, err.Error(), "kaname#1185")

	// Introspection positive confirmation age > 2s must fail closed.
	err = validateWorkloadFederationRuntimeReadiness(cfg, true, 5*time.Second)
	require.Error(t, err)
	require.Contains(t, err.Error(), "introspection")

	// Legacy 30s presentedCredential TTL must fail closed.
	badCfg := cfg
	badCfg.AuthN.PresentedCredential.RevocationCacheTTL = 30 * time.Second
	err = validateWorkloadFederationRuntimeReadiness(badCfg, true, 2*time.Second)
	require.Error(t, err)
	require.Contains(t, err.Error(), "revocation-cache-ttl")
}
