// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// Equal expiry is sufficient, provided the OLD source belongs to the same user.
// Each probe begins before the proposed update and rolls back completely.
func TestBindingGen1MetadataHeldDirectRead(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	focal := stageBinding(t, r, r.a, false)
	uid := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-covered-reader")
	other := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-unrelated-reader")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{uid, other})
	require.NoError(t, err)
	read := func(who, name, key string) domain.AccessBindingID {
		t.Helper()
		return groupLifecycleBinding(t, r, r.a, who, name, domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"}, MatchLabels: map[string]string{key: "on"}})
	}
	wanted := read(uid, "gen1_wanted", "next")
	prior := read(uid, "gen1_prior", "old")
	read(other, "gen1_other", "old")
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET expires_at=statement_timestamp()+interval '1 day' WHERE id=ANY($1::text[])`, []string{string(wanted), string(prior)})
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"old":"on"}' WHERE id=$1`, string(focal))
	require.NoError(t, err)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	probe := func(t *testing.T, setup func(pgx.Tx) error, ok bool) {
		t.Helper()
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		if setup != nil {
			require.NoError(t, setup(tx))
		}
		_, err = tx.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"next":"on"}' WHERE id=$1`, string(focal))
		if ok {
			require.NoError(t, err)
			return
		}
		var refused *pgconn.PgError
		require.ErrorAs(t, err, &refused)
		require.Equal(t, "42501", refused.Code)
		require.Equal(t, "binding_gen1_metadata_grant", refused.ConstraintName)
	}
	t.Run("equal expiry", func(t *testing.T) { probe(t, nil, true) })
	t.Run("longer expiry", func(t *testing.T) {
		probe(t, func(tx pgx.Tx) error {
			_, e := tx.Exec(r.ctx, `UPDATE kaname.access_bindings SET expires_at=expires_at+interval '1 minute' WHERE id=$1`, string(prior))
			return e
		}, true)
	})
	for _, tc := range []struct{ name, sql string }{
		{"shorter expiry", `UPDATE kaname.access_bindings SET expires_at=expires_at-interval '1 minute' WHERE id=$1`},
		{"expired", `UPDATE kaname.access_bindings SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`},
		{"pending", `UPDATE kaname.access_bindings SET status='PENDING' WHERE id=$1`},
		{"revoked, unrelated recipient remains", `UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=clock_timestamp() WHERE id=$1`},
		{"missing selector projection", `DELETE FROM kaname.role_rule_selectors WHERE role_id=(SELECT role_id FROM kaname.access_bindings WHERE id=$1)`},
		{"missing verb projection", `DELETE FROM kaname.role_verb WHERE role_id=(SELECT role_id FROM kaname.access_bindings WHERE id=$1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe(t, func(tx pgx.Tx) error { _, e := tx.Exec(r.ctx, tc.sql, string(prior)); return e }, false)
		})
	}
}
