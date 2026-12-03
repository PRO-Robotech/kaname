// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestGen1RuntimeMarkerACLPreservation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ownerDSN, _ := registrationOriginDB(t, "fresh")
	ctx := context.Background()
	owner, err := pgxpool.New(ctx, ownerDSN)
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	newLogin := func() string {
		t.Helper()
		login := ids.NewID("rol")
		quoted := pgx.Identifier{login}.Sanitize()
		_, err := owner.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN NOINHERIT")
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := owner.Exec(ctx, "DROP OWNED BY "+quoted)
			require.NoError(t, err)
			_, err = owner.Exec(ctx, "DROP ROLE "+quoted)
			require.NoError(t, err)
		})
		return login
	}
	runtime, executor, other := newLogin(), newLogin(), newLogin()
	bootstrap := func() {
		t.Helper()
		_, _, err := runCommandFS(t, migrations.FS, []string{
			"authority-bundle", "bootstrap", "--dsn", ownerDSN, "--image-only", "--runtime-role", runtime,
		}, nil)
		require.NoError(t, err)
	}
	configure := func(seat string) {
		t.Helper()
		_, err := owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtime, seat)
		require.NoError(t, err)
	}
	install := func(queries ...string) {
		t.Helper()
		require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
				return err
			}
			for _, query := range queries {
				if _, err := tx.Exec(ctx, query, runtime, executor); err != nil {
					return err
				}
			}
			return nil
		}))
	}

	const accountMarker = "kaname.authority_account_create_executor"
	const projectMarker = "kaname.authority_project_create_executor"
	const serviceAccountMarker = "kaname.authority_sa_create_executor"
	assertMarkerACLs := func(account, project, serviceAccount bool) {
		t.Helper()
		for _, test := range []struct {
			name string
			want bool
		}{
			{accountMarker, account}, {projectMarker, project}, {serviceAccountMarker, serviceAccount},
		} {
			var effective, direct bool
			require.NoError(t, owner.QueryRow(ctx, `SELECT has_table_privilege(r.oid,c.oid,'SELECT'),
				EXISTS(SELECT FROM aclexplode(c.relacl) a
					WHERE (a.grantor,a.grantee,a.privilege_type,a.is_grantable)=(c.relowner,r.oid,'SELECT',false))
				FROM pg_catalog.pg_class c CROSS JOIN pg_catalog.pg_roles r
				WHERE c.oid=$1::regclass AND r.rolname::text=$2`, test.name, runtime).Scan(&effective, &direct))
			require.Equal(t, test.want, effective, test.name)
			require.Equal(t, test.want, direct, test.name)
		}
	}

	bootstrap()
	configure(executor)
	const projectInstall = `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`
	installCreationWriters := func() {
		t.Helper()
		install(`SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`,
			projectInstall, `SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`)
	}
	installCreationWriters()
	assertMarkerACLs(true, true, true)

	_, err = owner.Exec(ctx, "REVOKE SELECT ON "+projectMarker+" FROM "+pgx.Identifier{runtime}.Sanitize())
	require.NoError(t, err)
	bootstrap()
	assertMarkerACLs(true, false, true)

	// An explicit installation can restore the revoked marker. Rotating away
	// and back on the same runtime does not repeat that installer.
	install(projectInstall)
	assertMarkerACLs(true, true, true)
	executorSQL := pgx.Identifier{executor}.Sanitize()
	_, err = owner.Exec(ctx, "ALTER ROLE "+executorSQL+" NOLOGIN")
	require.NoError(t, err)
	configure(other)
	assertMarkerACLs(false, false, false)
	_, err = owner.Exec(ctx, "ALTER ROLE "+executorSQL+" LOGIN")
	require.NoError(t, err)
	configure(executor)
	assertMarkerACLs(false, false, false)
	bootstrap()
	assertMarkerACLs(false, false, false)

	installCreationWriters()
	assertMarkerACLs(true, true, true)
	renamed := ids.NewID("rol")
	renamedSQL := pgx.Identifier{renamed}.Sanitize()
	_, err = owner.Exec(ctx, "ALTER ROLE "+executorSQL+" RENAME TO "+renamedSQL)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := owner.Exec(ctx, "ALTER ROLE "+renamedSQL+" RENAME TO "+executorSQL)
		require.NoError(t, err)
	})
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1(NULL,NULL)`)
	require.NoError(t, err)
	assertMarkerACLs(false, false, false)
}
