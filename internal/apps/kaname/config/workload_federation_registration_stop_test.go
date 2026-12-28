// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
)

func TestLoad_WorkloadFederationRegistrationStop(t *testing.T) {
	cfg, err := config.Load("")
	require.NoError(t, err)
	require.False(t, cfg.AuthN.ClientToken.WorkloadFederationRegistrationDisabled)

	cfg, err = config.Load(writeConfig(t, `
authn:
  client-token:
    workload-federation-registration-disabled: true
`))
	require.NoError(t, err)
	require.True(t, cfg.AuthN.ClientToken.WorkloadFederationRegistrationDisabled)
	require.False(t, cfg.AuthN.ClientToken.WorkloadFederationExchangeEnabled)

	t.Setenv("KANAME_AUTHN__CLIENT_TOKEN__WORKLOAD_FEDERATION_REGISTRATION_DISABLED", "true")
	cfg, err = config.Load("")
	require.NoError(t, err)
	require.True(t, cfg.AuthN.ClientToken.WorkloadFederationRegistrationDisabled)
}

func TestLoad_InlineFederationIssuanceStopAccounts(t *testing.T) {
	cfg, err := config.Load(writeConfig(t, `
authn:
  client-token:
    inline-federation-issuance-disabled-accounts: "account-one, account-two"
`))
	require.NoError(t, err)
	require.Equal(t, []string{"account-one", "account-two"}, cfg.AuthN.ClientToken.InlineIssuanceDisabledAccountList())

	cfg.AuthN.ClientToken.Enabled = true
	cfg.AuthN.ClientToken.InlineFederationIssuanceDisabledAccounts = "account-one,*"
	err = cfg.AuthN.ClientToken.Validate(cfg.AuthN.TokenSigning, "127.0.0.1:9096")
	require.ErrorContains(t, err, `inline-federation-issuance-disabled-accounts contains an invalid account ID "*"`)
}
