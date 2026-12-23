// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkloadFederationR4P0MigrationStructure(t *testing.T) {
	const filename = "20261222160000_workload_federation_r4_p0.sql"
	raw, err := FS.ReadFile(filename)
	require.NoError(t, err)

	offsets, ok := LocateMigrationSections(raw)
	require.True(t, ok, "migration must contain single -- +goose Up followed by -- +goose Down")
	require.Greater(t, offsets.DownDirective, offsets.UpBody)

	up := string(raw[offsets.UpBody:offsets.DownDirective])
	down := string(raw[offsets.DownBody:])

	for _, table := range []string{
		"kaname.external_issuers",
		"kaname.external_issuer_policies",
		"kaname.external_issuer_keys",
		"kaname.external_issuer_keyset_snapshots",
		"kaname.external_issuer_keyset_snapshot_keys",
		"kaname.external_issuer_key_revocations",
		"kaname.federated_subject_bindings",
		"kaname.federation_subject_fences",
		"kaname.federation_invalidation_events",
	} {
		require.Contains(t, up, "CREATE TABLE "+table)
		require.Contains(t, up, "REVOKE ALL ON "+table+" FROM PUBLIC")
		require.Contains(t, down, "DROP TABLE "+table)
	}

	require.Contains(t, up, "service_account_oauth_clients_provider_ref_fk_uq")
	require.Contains(t, up, "federated_subject_bindings_credential_fk")
	require.Contains(t, up, "federated_subject_bindings_provider_account_fk")
	require.Contains(t, up, "federated_subject_bindings_sa_account_fk")
	require.Contains(t, down, "WHERE trust_format = 'PROVIDER_REF'")
}
