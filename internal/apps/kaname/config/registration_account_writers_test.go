// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestRegistrationWriterLoadExactInitialScopeGeometry(t *testing.T) {
	const plan = `registration-account-writers:
  assignments:
    - assignment_id: scoped
      account_id: acc00000000000000001
      module: iori
`
	for _, tc := range []struct {
		name, yaml string
		want       []domain.RegistrationInitialScope
		invalid    bool
	}{
		{name: "absent"},
		{name: "empty", yaml: "      initial_registration_scopes: []\n", want: []domain.RegistrationInitialScope{}},
		{
			name: "present",
			yaml: "      initial_registration_scopes:\n        - project_id: prj00000000000000001\n          resource_types: [iori.application, iori.environment]\n",
			want: []domain.RegistrationInitialScope{{ProjectID: "prj00000000000000001", ResourceTypes: []string{"iori.application", "iori.environment"}}},
		},
		{name: "typo", yaml: "      initial_registration_scope: []\n", invalid: true},
		{name: "null", yaml: "      initial_registration_scopes: null\n", invalid: true},
		{name: "map", yaml: "      initial_registration_scopes: {}\n", invalid: true},
		{name: "scalar types", yaml: "      initial_registration_scopes:\n        - project_id: prj00000000000000001\n          resource_types: iori.application\n", invalid: true},
		{name: "unknown field", yaml: "      initial_registration_scopes:\n        - project_id: prj00000000000000001\n          resource_types: [iori.application]\n          all: true\n", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(plan+tc.yaml), 0600))
			cfg, err := Load(path)
			if tc.invalid {
				require.ErrorContains(t, err, "initial_registration_scope")
				return
			}
			require.NoError(t, err)
			require.NoError(t, cfg.ValidateRegistrationAccountWriters())
			require.Equal(t, tc.want, cfg.RegistrationAccountWriters.Assignments[0].InitialRegistrationScopes)
		})
	}
}

func TestRegistrationWriterDeclarationDistinguishesOmissionAndEmpty(t *testing.T) {
	// Объявление без списка назначений никогда не означает явно пустой план.
	c := Config{RegistrationAccountWriters: &RegistrationAccountWritersConfig{}}
	require.Error(t, c.ValidateRegistrationAccountWriters())
	c.RegistrationAccountWriters.Assignments = []domain.RegistrationAccountWriter{}
	require.NoError(t, c.ValidateRegistrationAccountWriters())
}

func TestRegistrationWriterProductionDeclarationIsRequired(t *testing.T) {
	for _, mode := range []Mode{ModeProduction, ModeProductionStrict} {
		c := Config{AuthN: AuthNConfig{Mode: mode}}
		require.EqualError(t, c.ValidateRegistrationAccountWriters(), "registration-account-writers must be explicitly declared")
		c.RegistrationAccountWriters = &RegistrationAccountWritersConfig{}
		require.EqualError(t, c.ValidateRegistrationAccountWriters(), "registration-account-writers.assignments must be explicitly declared (an empty list disables registrars)")
		c.RegistrationAccountWriters.Assignments = []domain.RegistrationAccountWriter{}
		require.NoError(t, c.ValidateRegistrationAccountWriters())
	}
}
