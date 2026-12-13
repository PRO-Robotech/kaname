// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

const (
	systemRoleCutoverPredecessor int64 = 20261203100002
	systemRoleCutoverVersion     int64 = 20261214090000
)

func TestSystemRolesCanonicalCutover(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}

	t.Run("fresh_installation", func(t *testing.T) {
		db, provider, dsn := systemRoleCutoverPredecessorDB(t)
		ctx := t.Context()
		var journalHead int64
		require.NoError(t, db.QueryRowContext(ctx, `SELECT coalesce(max(sequence_no), 0) FROM kaname.resource_journal`).Scan(&journalHead))
		journalHistory := func() []string {
			return queryStrings(t, db, `SELECT to_jsonb(j)::text FROM kaname.resource_journal j
				WHERE j.sequence_no <= $1`, journalHead)
		}
		historyBefore := journalHistory()
		require.NotEmpty(t, historyBefore, "предшествующий срез журнала должен содержать события")

		var expectedEvents, oldIDs []string
		for _, role := range []struct{ name, canonical string }{
			{domain.SystemAdminRoleName, domain.SystemAdminRoleID},
			{domain.SystemViewerRoleName, domain.SystemViewerRoleID},
		} {
			require.True(t, ids.HasKnownPrefix(role.canonical))
			var oldID string
			require.NoError(t, db.QueryRowContext(ctx, `SELECT id FROM kaname.roles WHERE name = $1`, role.name).Scan(&oldID))
			require.False(t, ids.HasKnownPrefix(oldID))
			oldIDs = append(oldIDs, oldID)
			expectedEvents = append(expectedEvents, "iam_role:"+role.canonical+":CREATED",
				"iam_role:"+role.canonical+":UPDATED", "iam_role:"+oldID+":DELETED")
		}
		roleImages := func() []string {
			return queryStrings(t, db, `SELECT (to_jsonb(r) - 'id')::text
				FROM kaname.roles r WHERE r.name IN ($1, $2)`,
				domain.SystemAdminRoleName, domain.SystemViewerRoleName)
		}
		queues := func() []string {
			return queryStrings(t, db, `
				SELECT 'fga:' || to_jsonb(o)::text FROM kaname.fga_outbox o
				UNION ALL SELECT 'subject:' || to_jsonb(o)::text FROM kaname.subject_change_outbox o
				UNION ALL SELECT 'audit:' || to_jsonb(o)::text FROM kaname.audit_outbox o`)
		}
		rolesBefore, queuesBefore := roleImages(), queues()

		_, err := provider.UpTo(ctx, systemRoleCutoverVersion)
		require.NoError(t, err)
		require.Equal(t, rolesBefore, roleImages())
		require.Equal(t, queuesBefore, queues())
		require.Equal(t, historyBefore, journalHistory(), "срез журнала до перехода должен остаться неизменным")
		var actualEvents string
		require.NoError(t, db.QueryRowContext(ctx, `
			SELECT string_agg(resource_kind || ':' || resource_id || ':' || event_type, ',' ORDER BY sequence_no)
			FROM kaname.resource_journal WHERE sequence_no > $1`, journalHead).Scan(&actualEvents))
		require.Equal(t, expectedEvents, strings.Split(actualEvents, ","))
		require.Empty(t, queryStrings(t, db, `SELECT id FROM kaname.roles WHERE id IN ($1, $2)
			UNION ALL SELECT id FROM kaname.access_bindings WHERE role_id IN ($1, $2)`, oldIDs[0], oldIDs[1]))
		require.ElementsMatch(t, []string{
			domain.SystemAdminRoleName + ":" + domain.SystemAdminRoleID,
			domain.SystemViewerRoleName + ":" + domain.SystemViewerRoleID,
		}, queryStrings(t, db, `SELECT name || ':' || id FROM kaname.roles WHERE name IN ($1, $2)`,
			domain.SystemAdminRoleName, domain.SystemViewerRoleName))
		for _, id := range []string{domain.SystemAdminRoleID, domain.SystemViewerRoleID} {
			require.ElementsMatch(t, []string{"role:" + id, "carriers:role:" + id, "carrier_latch:role:" + id},
				queryStrings(t, db, `SELECT key FROM kaname.authority_policy_epoch
					WHERE key IN ('role:' || $1, 'carriers:role:' || $1, 'carrier_latch:role:' || $1)`, id))
		}
		openFullSystemRoleCutover(t, dsn)

		_, err = provider.Down(ctx)
		require.ErrorContains(t, err, "system role ID cutover is irreversible")
		version, err := provider.GetDBVersion(ctx)
		require.NoError(t, err)
		require.Equal(t, systemRoleCutoverVersion, version)
	})

	t.Run("active_predecessor_refuses_without_changes", func(t *testing.T) {
		db, provider, dsn := systemRoleCutoverPredecessorDB(t)
		ctx := t.Context()
		roles := func() []string {
			return queryStrings(t, db, `SELECT to_jsonb(r)::text FROM kaname.roles r`)
		}
		before := roles()
		journal := func() []string {
			return queryStrings(t, db, `SELECT coalesce(max(sequence_no), 0)::text FROM kaname.resource_journal`)
		}
		openFullSystemRoleCutover(t, dsn)
		journalBefore := journal()
		_, err := provider.UpTo(ctx, systemRoleCutoverVersion)
		require.ErrorContains(t, err, "system role ID cutover requires a fresh installation")
		version, err := provider.GetDBVersion(ctx)
		require.NoError(t, err)
		require.Equal(t, systemRoleCutoverPredecessor, version)
		require.Equal(t, before, roles())
		require.Equal(t, journalBefore, journal())
	})
}

func systemRoleCutoverPredecessorDB(t *testing.T) (*sql.DB, *goose.Provider, string) {
	t.Helper()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	_, err = provider.UpTo(t.Context(), systemRoleCutoverPredecessor)
	require.NoError(t, err)
	return db, provider, dsn
}

func openFullSystemRoleCutover(t *testing.T, dsn string) {
	t.Helper()
	ctx := t.Context()
	owner, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	catalog, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, authzmodel.DSL, catalog, granteffect.ProjectorVersion)
	require.NoError(t, err)
	repo := kanamepg.New(owner, nil)
	require.NoError(t, repo.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, repo.ActivateFullAuthorityBundle(ctx, bundle))
	require.NoError(t, repo.ValidateFullAuthorityBundle(ctx, bundle))
}
