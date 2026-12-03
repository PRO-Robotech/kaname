// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestStageModuleSeedWithoutBusinessWritesThroughMigrator(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	dsn, db := registrationOriginDB(t, "fresh")
	run := func(action string, flags ...string) (string, error) {
		t.Helper()
		args := append([]string{"authority-bundle", action, "--dsn", dsn}, flags...)
		out, _, err := runCommandFS(t, migrations.FS, args, nil)
		return out, err
	}
	approvalCount := func() string {
		t.Helper()
		return registrationScalar(t, db, `SELECT count(*)::text FROM ONLY kaname.authority_module_seed_approval`)
	}
	businessRows := func() string {
		t.Helper()
		return registrationScalar(t, db, `SELECT json_build_array(
			(SELECT count(*) FROM kaname.service_accounts),
			(SELECT count(*) FROM kaname.groups),
			(SELECT count(*) FROM kaname.group_members),
			(SELECT count(*) FROM kaname.access_bindings),
			(SELECT count(*) FROM kaname.resource_journal),
			(SELECT count(*) FROM kaname.fga_outbox))::text`)
	}
	stageSeed := func() (string, error) {
		t.Helper()
		return run(stageModuleSeedAction, "--gen1", "--image-only")
	}
	readReceipt := func(out string) string {
		t.Helper()
		var receipt struct {
			Action     string `json:"action"`
			Status     string `json:"status"`
			Module     string `json:"module"`
			Selection  string `json:"selection"`
			ApprovalID string `json:"approval_id"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &receipt))
		require.Equal(t, stageModuleSeedAction, receipt.Action)
		require.Equal(t, "staged", receipt.Status)
		require.Equal(t, "iam", receipt.Module)
		require.Equal(t, "image-own", receipt.Selection)
		require.NotEmpty(t, receipt.ApprovalID)
		return receipt.ApprovalID
	}

	out, err := stageSeed()
	require.Error(t, err, "an uninitialized authority cannot stage a seed")
	require.Empty(t, out)
	require.Equal(t, "0", approvalCount())

	_, err = run("stage", "--image-only")
	require.NoError(t, err)
	before := businessRows()
	out, err = stageSeed()
	require.NoError(t, err)
	id := readReceipt(out)
	require.Equal(t, "1", approvalCount())
	require.Equal(t, before, businessRows(), "approval stages metadata only")

	_, err = run("activate", "--image-only")
	require.NoError(t, err)
	out, err = stageSeed()
	require.NoError(t, err)
	require.Equal(t, id, readReceipt(out))
	require.Equal(t, "1", approvalCount())
	require.Equal(t, before, businessRows())

	_, err = db.Exec(`UPDATE kaname.authority_module_seed_approval SET raw_digest = raw_digest`)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23001", pgErr.Code)
	_, err = run("close")
	require.NoError(t, err)
	out, err = stageSeed()
	require.Error(t, err, "a closed generation cannot return an old approval")
	require.Empty(t, out)
	require.Equal(t, "1", approvalCount())
	require.Equal(t, before, businessRows())
}
