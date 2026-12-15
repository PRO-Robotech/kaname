// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
)

func TestInteractiveClientAudiencesLoad(t *testing.T) {
	cfg, err := config.Load(writeConfig(t, `
authn:
  interactive-client:
    allowed-audiences:
      - https://first.example
      - https://second.example
`))
	require.NoError(t, err)
	require.Equal(t, []string{"https://first.example", "https://second.example"}, cfg.AuthN.InteractiveClient.AllowedAudiences)
	require.NoError(t, cfg.AuthN.InteractiveClient.Validate())
}

func TestInteractiveClientAudiencesRejectInvalidStartupConfiguration(t *testing.T) {
	for _, audiences := range [][]string{{""}, {"first second"}, {"first\t"}, {"duplicate", "duplicate"}} {
		cfg := config.Config{AuthN: config.AuthNConfig{
			InteractiveClient: config.InteractiveClientConfig{AllowedAudiences: audiences},
		}}
		require.ErrorContains(t, cfg.Validate(), "authn.interactive-client.allowed-audiences")
	}
	require.NoError(t, (config.InteractiveClientConfig{}).Validate())
}
