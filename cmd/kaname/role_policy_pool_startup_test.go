// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/stretchr/testify/require"
)

func TestPrepareRolePolicyPoolRequiresParticipant(t *testing.T) {
	for _, mode := range []struct{ name, participation string }{
		{name: "default"},
		{name: "explicit legacy", participation: "legacy"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: mode.participation}}
			pool, writers, err := prepareRolePolicyPool(t.Context(), cfg, nil, nil)
			require.NoError(t, err)
			require.Nil(t, pool)
			require.Nil(t, writers)

			cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: "role_executor"}
			pool, writers, err = prepareRolePolicyPool(t.Context(), cfg, nil, nil)
			require.EqualError(t, err, "repository.postgres.role-writer requires authority-protocol.participation=participant")
			require.Nil(t, pool)
			require.Nil(t, writers)
		})
	}
}
