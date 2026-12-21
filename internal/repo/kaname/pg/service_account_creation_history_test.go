// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// RequireReservationCreationReady checks the verifier shipped with the
// December 3 reservation migrations. The current writer must reject this
// schema. Keep its ownership, shape, ACL and enrollment checks intact here.
func RequireReservationCreationReady(t *testing.T, ctx context.Context, p *RolePolicyWriters) {
	t.Helper()
	const before = "57e21eb5a22ca142cfa3ed0c34e7d6b7957c9ee347121c942394115ee52d43ef"
	const after = "813a5c4003edf84288bb3ed0ba84d5a26c7b786fbbeb7f74dda0bb7f38d8a69f"
	require.Equal(t, 1, strings.Count(serviceAccountCreationReadinessSQL, after))
	historical := strings.Replace(serviceAccountCreationReadinessSQL, after, before, 1)
	require.NoError(t, p.ValidateFor(p.shared, p.policy.bundle))
	require.NoError(t, pgx.BeginTxFunc(ctx, p.policy.repo.master, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, historical); err != nil {
			return err
		}
		return requireCredentialWriterProof(ctx, tx, `SELECT kaname.authority_sa_create_ready_v1($1::oid,$2::text)`, p.runtimeOID, p.runtimeName)
	}))
}

// RequireReservationUserReady checks the catalog and the live role pair on
// the reservation schema. That schema has no account suspension tables.
// Keep the original three function proofs, ownership and ACL checks. The
// production writer must independently refuse to run on this predecessor.
func RequireReservationUserReady(t *testing.T, ctx context.Context, p *RolePolicyWriters) {
	t.Helper()
	require.NoError(t, p.ValidateFor(p.shared, p.policy.bundle))
	require.NoError(t, pgx.BeginTxFunc(ctx, p.policy.repo.master, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var installed, verified bool
		if err := tx.QueryRow(ctx, userReadinessFunctionsSQL).Scan(&installed, &verified); err != nil {
			return err
		}
		require.True(t, installed)
		require.True(t, verified)
		return requireCredentialWriterProof(ctx, tx, "SELECT current_user=session_user AND kaname.authority_role_actor_pair_ready_v1($1::oid,$2::text) AND kaname.authority_metadata_user_access_label_ready_v1()", p.runtimeOID, p.runtimeName)
	}))
}
