// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Приёмка §4.2 проверяет постоянный алиас на живой базе. Каждый вариант
// заводит отдельную служебную запись, поэтому обновление существующей записи
// не может скрыть ошибку выбора аккаунта.
package pg_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

const windowProbeManifest = `
apiVersion: iam/v1
module: vpc
resources: []
seed:
  serviceAccounts:
    - name: %[1]s
      account: %[2]s
      description: "Module service account for the alias probe"
  joins:
    - serviceAccount: {account: %[2]s, name: %[1]s}
      group: {account: %[2]s, name: module-relation-writers}
      why: "проба разрешения имени системного аккаунта"
`

func TestModuleSeedApplier_WindowResolvesBothSpellingsToOneRow(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres: свойство утверждается прогоном, а не чтением кода")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, pgtest.NewDB(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)

	var systemID string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT id FROM kaname.accounts WHERE name = 'system'`).Scan(&systemID))
	var accountsBefore int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.accounts`).Scan(&accountsBefore))

	applier := moduleseed.NewApplier(kanamepg.NewModuleSeedWriteRepo(pool))
	for _, tc := range []struct {
		spelling    string
		serviceName string
	}{
		{spelling: "system", serviceName: "alias-probe-canonical"},
		{spelling: "kacho-system", serviceName: "alias-probe-legacy"},
	} {
		t.Run(tc.spelling, func(t *testing.T) {
			m, err := manifest.Load([]byte(fmt.Sprintf(windowProbeManifest, tc.serviceName, tc.spelling)))
			require.NoError(t, err)

			report, err := applier.ApplyAll(ctx, []*manifest.Manifest{m})
			require.NoError(t, err)
			declared, written := report.Totals()
			require.Equal(t, 2, declared)
			require.Equal(t, declared, written)

			var accountID string
			require.NoError(t, pool.QueryRow(ctx,
				`SELECT account_id FROM kaname.service_accounts WHERE name = $1`, tc.serviceName).Scan(&accountID))
			require.Equal(t, systemID, accountID)
		})
	}

	var accountsAfter int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.accounts`).Scan(&accountsAfter))
	require.Equal(t, accountsBefore, accountsAfter)
}

// KAN-SEED-1-08 проверяет именованный отказ и откат предшествующей записи
// из того же манифеста.
func TestModuleSeedApplier_WindowDoesNotWidenToAThirdName(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, pgtest.NewDB(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)

	const thirdName = `
apiVersion: iam/v1
module: vpc
resources: []
seed:
  serviceAccounts:
    - name: alias-probe-before-error
      account: system
      description: "Module service account preceding the invalid reference"
    - name: alias-probe-rejected
      account: sistem
      description: "Module service account in the unknown account"
`
	m, err := manifest.Load([]byte(thirdName))
	require.NoError(t, err)

	applier := moduleseed.NewApplier(kanamepg.NewModuleSeedWriteRepo(pool))
	report, err := applier.ApplyAll(ctx, []*manifest.Manifest{m})
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.ErrorContains(t, err, "sistem")
	declared, written := report.Totals()
	require.Equal(t, 2, declared)
	require.Equal(t, 1, written, "первая запись должна дойти до отката")

	var persisted int
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT count(*) FROM kaname.service_accounts
		WHERE name IN ('alias-probe-before-error', 'alias-probe-rejected')`).Scan(&persisted))
	require.Zero(t, persisted)
}
