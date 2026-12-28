// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestUserMetadataGen1RequiresCoherentManifestVersion(t *testing.T) {
	for _, suffix := range []string{"_native_batch_registration_points.sql", "_binding_verification_delta.sql", "_operation_execution.sql"} {
		t.Run(suffix, func(t *testing.T) {
			requireCoherentMetadataTransition(t, suffix)
		})
	}
}

func requireCoherentMetadataTransition(t *testing.T, suffix string) {
	t.Helper()
	stage, previous := historicalMigrationStage(t, suffix)
	previousStage := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, previousStage)
	provider := historicalMigrationProvider(t, r, previousStage)
	restoreStagedMigrationAtCleanup(t, provider, stage.version)
	seat, name, _ := roleActorFiniteLogin(t, r)
	seatRepo := kanamepg.New(seat, nil)
	_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_user_gen1_metadata_install_v1($1::regrole,$2::regrole,true)`, r.role, name)
	require.NoError(t, err)

	assertReady := func(t *testing.T) {
		t.Helper()
		writer, err := kanamepg.NewStagedUserMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, writer)
	}
	routines := []string{
		"kaname._authority_full_contract_storage_v3()",
		"kaname._authority_metadata_user_exports_v1(oid,boolean)",
		"kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)",
	}
	if suffix == "_operation_execution.sql" {
		routines[0] = "kaname._authority_metadata_user_operation_triggers_v1()"
	}
	readDefinitions := func() []string {
		t.Helper()
		definitions := make([]string, len(routines))
		for i, routine := range routines {
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_functiondef(to_regprocedure($1))`, routine).Scan(&definitions[i]))
		}
		return definitions
	}
	assertMixedDenied := func(t *testing.T, current, other []string) {
		t.Helper()
		for i, routine := range routines {
			t.Run(routine, func(t *testing.T) {
				_, err := r.admin.Exec(r.ctx, other[i])
				require.NoError(t, err)
				t.Cleanup(func() {
					cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 5*time.Second)
					defer cancel()
					_, err := r.admin.Exec(cleanup, current[i])
					require.NoError(t, err)
				})
				writer, err := kanamepg.NewStagedUserMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
				require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
				require.Nil(t, writer)
			})
			assertReady(t)
		}
	}

	assertReady(t)
	old := readDefinitions()
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	assertReady(t)
	updated := readDefinitions()
	for i, routine := range routines {
		require.NotEqual(t, old[i], updated[i], routine)
	}
	t.Run("older-routine-in-updated-schema", func(t *testing.T) {
		assertMixedDenied(t, updated, old)
	})
	_, err = provider.Down(r.ctx)
	require.NoError(t, err)
	assertReady(t)
	t.Run("newer-routine-in-previous-schema", func(t *testing.T) {
		assertMixedDenied(t, old, updated)
	})
}
