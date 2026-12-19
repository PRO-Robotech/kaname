// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
)

func TestServiceFormValidatedBeforeStartup(t *testing.T) {
	cfg := fullyPopulatedProduction()
	cfg.AuthN.ServiceNameForm = "custom-{service}-pod"
	cfg.AuthN.TrustedForwarderSANs = []string{"spiffe://kacho.cloud/ns/kacho/sa/custom-api-gateway-pod"}
	cfg.AuthN.ModuleIdentities = []string{"kacho/custom-api-gateway-pod=edge@internal"}
	require.NoError(t, cfg.Validate())
	for _, f := range []string{"", "{service}", "other-{service}-pod"} {
		cfg.AuthN.ServiceNameForm = f
		require.ErrorContains(t, cfg.Validate(), "authn.service-name-form")
	}
}

func TestServiceFormEnv(t *testing.T) {
	t.Setenv("KANAME_AUTHN__SERVICE_NAME_FORM", "team-{service}")
	cfg, err := config.Load("")
	require.NoError(t, err)
	require.Equal(t, "team-{service}", cfg.AuthN.ServiceNameForm)
}
