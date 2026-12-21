// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Only the fixture owner may set up a suspended account. Use full version
// 3 admission, including the publication's current model and catalog.
func SetAccountSuspensionForTest(t *testing.T, ctx context.Context, admin *pgxpool.Pool, bundle *granteffect.Bundle, account string, suspend bool, revision int64) {
	t.Helper()
	tx, e := admin.Begin(ctx)
	require.NoError(t, e)
	defer func() { _ = tx.Rollback(ctx) }()
	id := bundle.Identity()
	var at time.Time
	e = tx.QueryRow(ctx, `SELECT kaname.authority_protocol_enter_typed_v3(
  'accounts',ARRAY[$1::text],jsonb_build_array(jsonb_build_object('kind','account','id',$1::text)),
  'resource',$2,$3,$4,'participant')`, account, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&at)
	require.NoError(t, e)
	tag, e := tx.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
 WHERE account_id=$1 AND revision=$3 AND suspended<>$2`, account, suspend, revision)
	require.NoError(t, e)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(ctx))
}
