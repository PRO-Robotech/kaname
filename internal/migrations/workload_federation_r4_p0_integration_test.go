// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func seedR4AccountAndSA(t *testing.T, db *sql.DB, accID, accName, usrID, saID, saName string) {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`SET CONSTRAINTS ALL DEFERRED`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO kaname.accounts (id, name, owner_user_id) VALUES ($1, $2, $3)`,
		accID, accName, usrID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO kaname.users (id, account_id, external_id, email, display_name, invite_status)
		VALUES ($1, $2, '', $3, $4, 'PENDING')`,
		usrID, accID, accName+"@example.invalid", accName)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO kaname.service_accounts (id, account_id, name, enabled)
		VALUES ($1, $2, $3, true)`,
		saID, accID, saName)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

func TestIntegration_WorkloadFederationR4P0SchemaInvariants(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test skipped in -short mode")
	}
	db := openMigratedIAM(t)

	seedR4AccountAndSA(t, db, "acc_r4_a_00000000001", "r4-acc-a", "usr_r4_a_00000000001", "sva_r4_a_00000000001", "r4-sa-a")
	seedR4AccountAndSA(t, db, "acc_r4_b_00000000002", "r4-acc-b", "usr_r4_b_00000000002", "sva_r4_b_00000000002", "r4-sa-b")

	digestBytes := sha256.Sum256([]byte("policy-v1"))
	digest := "sha256:" + hex.EncodeToString(digestBytes[:])
	thumbBytes := sha256.Sum256([]byte("pub-key-1"))
	thumb := hex.EncodeToString(thumbBytes[:])

	// 1. Two accounts register the same issuer with distinct assertion_audience.
	for _, tc := range []struct {
		id, acc, name, aud string
	}{
		{"wip_r4_acc_a_00001", "acc_r4_a_00000000001", "prod-eu", "https://kaname.example/r4/wip_r4_acc_a_00001"},
		{"wip_r4_acc_b_00002", "acc_r4_b_00000000002", "prod-eu", "https://kaname.example/r4/wip_r4_acc_b_00002"},
	} {
		_, err := db.Exec(`
			INSERT INTO kaname.external_issuers (id, account_id, name, issuer, profile, assertion_audience, state, etag)
			VALUES ($1, $2, $3, 'https://oidc.cluster.example/shared', 'KUBERNETES', $4, 'ACTIVE', 'etag-1')`,
			tc.id, tc.acc, tc.name, tc.aud)
		require.NoError(t, err)

		_, err = db.Exec(`
			INSERT INTO kaname.external_issuer_policies (provider_id, version, account_id, digest, trust_mode, allowed_algorithms, max_jwt_lifetime_seconds, active_generation)
			VALUES ($1, 1, $2, $3, 'PINNED', ARRAY['ES256'], 3600, 1)`,
			tc.id, tc.acc, digest)
		require.NoError(t, err)
	}

	// Duplicate global assertion_audience must fail.
	_, err := db.Exec(`
		INSERT INTO kaname.external_issuers (id, account_id, name, issuer, profile, assertion_audience, state, etag)
		VALUES ('wip_r4_dup_aud_003', 'acc_r4_b_00000000002', 'prod-dup', 'https://oidc.cluster.example/other', 'KUBERNETES', 'https://kaname.example/r4/wip_r4_acc_a_00001', 'ACTIVE', 'etag-1')`)
	require.Error(t, err)

	// 2. Legacy KEYPAIR row omitting trust_format defaults cleanly to 'INLINE',
	// while explicit NULL trust_format is rejected after Wave 3 NOT NULL tightening.
	_, err = db.Exec(`
		INSERT INTO kaname.service_account_oauth_clients
			(id, sva_id, created_by_user_id, public_key_pem, key_algorithm, trusted_subjects, credential_kind, secret_hash, trust_format)
		VALUES ('soc00000000000000000', 'sva_r4_a_00000000001', 'usr_r4_a_00000000001', 'PEM', 'ES256', '[]'::jsonb, 'KEYPAIR', '\x'::bytea, NULL)`)
	require.Error(t, err)

	_, err = db.Exec(`
		INSERT INTO kaname.service_account_oauth_clients
			(id, sva_id, created_by_user_id, public_key_pem, key_algorithm, trusted_subjects, credential_kind, secret_hash)
		VALUES ('soc00000000000000001', 'sva_r4_a_00000000001', 'usr_r4_a_00000000001', 'PEM', 'ES256', '[]'::jsonb, 'KEYPAIR', '\x'::bytea)`)
	require.NoError(t, err)

	// 3. PROVIDER_REF row with non-empty trusted_subjects or non-empty key_algorithm must fail shape CHECK.
	_, err = db.Exec(`
		INSERT INTO kaname.service_account_oauth_clients
			(id, sva_id, created_by_user_id, public_key_pem, key_algorithm, trusted_subjects, credential_kind, secret_hash, trust_format)
		VALUES ('soc00000000000000002', 'sva_r4_a_00000000001', 'usr_r4_a_00000000001', '', 'ES256', '[]'::jsonb, 'FEDERATED', '\x'::bytea, 'PROVIDER_REF')`)
	require.Error(t, err)

	// Valid PROVIDER_REF credential row in Account A.
	_, err = db.Exec(`
		INSERT INTO kaname.service_account_oauth_clients
			(id, sva_id, created_by_user_id, public_key_pem, key_algorithm, trusted_subjects, credential_kind, secret_hash, trust_format, declared_audiences)
		VALUES ('soc00000000000000003', 'sva_r4_a_00000000001', 'usr_r4_a_00000000001', '', '', '[]'::jsonb, 'FEDERATED', '\x'::bytea, 'PROVIDER_REF', ARRAY['https://access.example.invalid'])`)
	require.NoError(t, err)

	// Valid PROVIDER_REF credential row in Account B.
	_, err = db.Exec(`
		INSERT INTO kaname.service_account_oauth_clients
			(id, sva_id, created_by_user_id, public_key_pem, key_algorithm, trusted_subjects, credential_kind, secret_hash, trust_format, declared_audiences)
		VALUES ('soc00000000000000004', 'sva_r4_b_00000000002', 'usr_r4_b_00000000002', '', '', '[]'::jsonb, 'FEDERATED', '\x'::bytea, 'PROVIDER_REF', ARRAY['https://access.example.invalid'])`)
	require.NoError(t, err)

	// 4. Cross-account binding (Account A issuer + Account B SA) must fail composite FK.
	_, err = db.Exec(`
		INSERT INTO kaname.federated_subject_bindings
			(credential_id, provider_id, policy_version, policy_digest, account_id, sva_id, subject)
		VALUES ('soc00000000000000004', 'wip_r4_acc_a_00001', 1, $1, 'acc_r4_b_00000000002', 'sva_r4_b_00000000002', 'system:serviceaccount:payments:backend')`,
		digest)
	require.Error(t, err)

	// 5. Binding against a KEYPAIR credential must fail composite credential FK.
	_, err = db.Exec(`
		INSERT INTO kaname.federated_subject_bindings
			(credential_id, provider_id, policy_version, policy_digest, account_id, sva_id, subject)
		VALUES ('soc00000000000000001', 'wip_r4_acc_a_00001', 1, $1, 'acc_r4_a_00000000001', 'sva_r4_a_00000000001', 'system:serviceaccount:payments:backend')`,
		digest)
	require.Error(t, err)

	// 6. Both accounts bind the identical subject under their own providers independently.
	_, err = db.Exec(`
		INSERT INTO kaname.federated_subject_bindings
			(credential_id, provider_id, policy_version, policy_digest, account_id, sva_id, subject)
		VALUES ('soc00000000000000003', 'wip_r4_acc_a_00001', 1, $1, 'acc_r4_a_00000000001', 'sva_r4_a_00000000001', 'system:serviceaccount:payments:backend')`,
		digest)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO kaname.federated_subject_bindings
			(credential_id, provider_id, policy_version, policy_digest, account_id, sva_id, subject)
		VALUES ('soc00000000000000004', 'wip_r4_acc_b_00002', 1, $1, 'acc_r4_b_00000000002', 'sva_r4_b_00000000002', 'system:serviceaccount:payments:backend')`,
		digest)
	require.NoError(t, err)

	// 7. Keys, snapshots, revocations, fences, and invalidation events obey constraints.
	_, err = db.Exec(`
		INSERT INTO kaname.external_issuer_keys (id, provider_id, kid, thumbprint_sha256, algorithm, public_key_pem)
		VALUES ('wik_r4_k1_0000001', 'wip_r4_acc_a_00001', 'kid-1', $1, 'ES256', '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----')`,
		thumb)
	require.NoError(t, err)

	now := time.Now().UTC()
	_, err = db.Exec(`
		INSERT INTO kaname.external_issuer_keyset_snapshots (provider_id, policy_version, generation, checksum_sha256, confirmed_at, stale_after)
		VALUES ('wip_r4_acc_a_00001', 1, 1, $1, $2, $3)`,
		thumb, now, now.Add(30*time.Minute))
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO kaname.external_issuer_keyset_snapshot_keys (provider_id, policy_version, generation, key_id)
		VALUES ('wip_r4_acc_a_00001', 1, 1, 'wik_r4_k1_0000001')`)
	require.NoError(t, err)

	// 8. Deleting the credential cascades binding removal and writes minted cutoff via existing trigger.
	_, err = db.Exec(`DELETE FROM kaname.service_account_oauth_clients WHERE id = 'soc00000000000000003'`)
	require.NoError(t, err)
	var bindingCount int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM kaname.federated_subject_bindings WHERE credential_id = 'soc00000000000000003'`).Scan(&bindingCount))
	require.Zero(t, bindingCount)
	var cutoffCount int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM kaname.minted_token_revocations WHERE subject = 'soc00000000000000003'`).Scan(&cutoffCount))
	require.Equal(t, 1, cutoffCount)
}

func TestIntegration_WorkloadFederationR4P0DownGuardAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test skipped in -short mode")
	}
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	_, err = provider.Up(ctx)
	require.NoError(t, err)

	seedR4AccountAndSA(t, db, "acc_r4_dn_0000000001", "r4-dn", "usr_r4_dn_0000000001", "sva_r4_dn_0000000001", "r4-dn-sa")
	_, err = db.Exec(`
		INSERT INTO kaname.service_account_oauth_clients
			(id, sva_id, created_by_user_id, public_key_pem, key_algorithm, trusted_subjects, credential_kind, secret_hash, trust_format)
		VALUES ('soc00000000000000099', 'sva_r4_dn_0000000001', 'usr_r4_dn_0000000001', '', '', '[]'::jsonb, 'FEDERATED', '\x'::bytea, 'PROVIDER_REF')`)
	require.NoError(t, err)

	// Down past P0 migration (20261224140000) must refuse while active PROVIDER_REF rows exist.
	_, err = provider.DownTo(ctx, 20261223173000)
	require.Error(t, err)

	// Re-apply up cleanly, remove PROVIDER_REF row, then verify clean full rollback and re-apply.
	_, err = provider.Up(ctx)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM kaname.service_account_oauth_clients WHERE id = 'soc00000000000000099'`)
	require.NoError(t, err)
	_, err = provider.DownTo(ctx, 20261223173000)
	require.NoError(t, err)
	_, err = provider.Up(ctx)
	require.NoError(t, err)
}
