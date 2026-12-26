// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestStageModuleSeedWithoutBusinessWritesThroughMigrator(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	dsn, db := registrationOriginDB(t, "fresh")
	run := func(t *testing.T, action string, flags ...string) (string, error) {
		t.Helper()
		args := append([]string{"authority-bundle", action, "--dsn", dsn}, flags...)
		out, _, err := runCommandFS(t, migrations.FS, args, nil)
		return out, err
	}
	approvalCount := func(t *testing.T) string {
		t.Helper()
		return registrationScalar(t, db, `SELECT count(*)::text FROM ONLY kaname.authority_module_seed_approval`)
	}
	businessRows := func(t *testing.T) string {
		t.Helper()
		return registrationScalar(t, db, `SELECT json_build_array(
			(SELECT count(*) FROM kaname.service_accounts),
			(SELECT count(*) FROM kaname.groups),
			(SELECT count(*) FROM kaname.group_members),
			(SELECT count(*) FROM kaname.access_bindings),
			(SELECT count(*) FROM kaname.resource_journal),
			(SELECT count(*) FROM kaname.fga_outbox))::text`)
	}
	stageSeed := func(t *testing.T) (string, error) {
		t.Helper()
		return run(t, stageModuleSeedAction, "--gen1", "--image-only")
	}
	readReceipt := func(t *testing.T, out string) string {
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

	out, err := stageSeed(t)
	require.Error(t, err, "an uninitialized authority cannot stage a seed")
	require.Empty(t, out)
	require.Equal(t, "0", approvalCount(t))

	_, err = run(t, "stage", "--image-only")
	require.NoError(t, err)
	before := businessRows(t)
	out, err = stageSeed(t)
	require.NoError(t, err)
	id := readReceipt(t, out)
	require.Equal(t, "1", approvalCount(t))
	require.Equal(t, before, businessRows(t), "approval stages metadata only")

	_, err = run(t, "activate", "--image-only")
	require.NoError(t, err)
	out, err = stageSeed(t)
	require.NoError(t, err)
	require.Equal(t, id, readReceipt(t, out))
	require.Equal(t, "1", approvalCount(t))
	require.Equal(t, before, businessRows(t))

	t.Run("replay while a reader holds a protected table", func(t *testing.T) {
		require.Equal(t, "16", registrationScalar(t, db, `SELECT (current_setting('server_version_num')::int / 10000)::text`))
		reader, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
		require.NoError(t, err)
		defer reader.Rollback()
		var count int
		require.NoError(t, reader.QueryRow(`SELECT count(*) FROM ONLY kaname.accounts`).Scan(&count))
		var held bool
		require.NoError(t, reader.QueryRow(`
SELECT EXISTS (SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND relation='kaname.accounts'::regclass
  AND locktype='relation' AND mode='AccessShareLock' AND granted)`).Scan(&held))
		require.True(t, held)

		// The former path takes an AccessExclusiveLock on every dependency.
		// Observe that exact conflict without releasing the first transaction.
		drain, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		require.NoError(t, err)
		defer drain.Rollback()
		_, err = drain.Exec(`SELECT kaname.authority_protocol_drain()`)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "55P03", pgErr.Code)
		require.Contains(t, pgErr.Where, "LOCK TABLE kaname.accounts")
		require.NoError(t, drain.Rollback())

		out, err := stageSeed(t)
		if err != nil {
			t.Log(registrationScalar(t, db, `SELECT string_agg(conname||' '||pg_get_constraintdef(oid), E'\n' ORDER BY conname)
FROM pg_constraint WHERE conrelid='kaname.authority_module_seed_approval'::regclass`))
		}
		require.NoError(t, err, "an unchanged approval must complete before the reader releases its lock")
		require.Equal(t, id, readReceipt(t, out))
		require.NoError(t, reader.Commit())
		require.Equal(t, "1", approvalCount(t))
		require.Equal(t, before, businessRows(t))
	})

	t.Run("reject a duplicate authority guard", func(t *testing.T) {
		_, err := db.Exec(`
CREATE TRIGGER seed_replay_test_extra_guard BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON kaname.accounts
FOR EACH STATEMENT EXECUTE FUNCTION kaname.authority_protocol_statement_guard()`)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.Exec(`DROP TRIGGER seed_replay_test_extra_guard ON kaname.accounts`)
			require.NoError(t, err)
		})
		out, err := stageSeed(t)
		require.ErrorContains(t, err, "authority guards are incomplete or disabled")
		require.Empty(t, out)
		require.Equal(t, "1", approvalCount(t))
	})

	t.Run("defer to the changed staging function", func(t *testing.T) {
		const stageFunction = "ALTER FUNCTION kaname.authority_module_seed_approval_stage_v1(text,text,bigint,text,text,text,bytea,integer,text,text,text,bigint,text,jsonb)"
		_, err := db.Exec(stageFunction + " STRICT")
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.Exec(stageFunction + " CALLED ON NULL INPUT")
			require.NoError(t, err)
		})
		out, err := stageSeed(t)
		require.ErrorContains(t, err, "cannot scan NULL into *string")
		require.Empty(t, out)
		require.Equal(t, "1", approvalCount(t))
	})

	t.Run("defer to a new check on inserts", func(t *testing.T) {
		_, err := db.Exec(`ALTER TABLE kaname.authority_module_seed_approval
 ADD CONSTRAINT seed_replay_test_check CHECK (actions <> '[]'::jsonb) NOT VALID`)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.Exec(`ALTER TABLE kaname.authority_module_seed_approval DROP CONSTRAINT seed_replay_test_check`)
			require.NoError(t, err)
		})
		out, err := stageSeed(t)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "23514", pgErr.Code)
		require.Equal(t, "seed_replay_test_check", pgErr.ConstraintName)
		require.Empty(t, out)
		require.Equal(t, "1", approvalCount(t))
	})

	t.Run("defer to a changed validated check", func(t *testing.T) {
		var replacement string
		require.NoError(t, db.QueryRow(`SELECT format(
 'ALTER TABLE kaname.authority_module_seed_approval DROP CONSTRAINT authority_module_seed_approval_actions_check,
  ADD CONSTRAINT authority_module_seed_approval_actions_check CHECK (approval_id = %L::uuid)', $1::text)`, id).Scan(&replacement))
		_, err := db.Exec(replacement)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.Exec(`ALTER TABLE kaname.authority_module_seed_approval
 DROP CONSTRAINT authority_module_seed_approval_actions_check,
 ADD CONSTRAINT authority_module_seed_approval_actions_check CHECK (kaname._authority_module_seed_actions_valid_v1(actions))`)
			require.NoError(t, err)
		})
		out, err := stageSeed(t)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "23514", pgErr.Code)
		require.Equal(t, "authority_module_seed_approval_actions_check", pgErr.ConstraintName)
		require.Empty(t, out)
		require.Equal(t, "1", approvalCount(t))
	})

	// Change a stored field in this isolated fixture and leave the immutable
	// trigger back in force when the migrator runs.
	editApprovals := func(t *testing.T, statement string, args ...any) {
		t.Helper()
		tx, err := db.Begin()
		require.NoError(t, err)
		defer tx.Rollback()
		_, err = tx.Exec(`ALTER TABLE kaname.authority_module_seed_approval DISABLE TRIGGER authority_module_seed_approval_immutable`)
		require.NoError(t, err)
		_, err = tx.Exec(statement, args...)
		require.NoError(t, err)
		_, err = tx.Exec(`ALTER TABLE kaname.authority_module_seed_approval ENABLE ALWAYS TRIGGER authority_module_seed_approval_immutable`)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
	}
	for _, digest := range []string{"document_digest", "raw_digest"} {
		t.Run("stage current key beside a different "+digest, func(t *testing.T) {
			var original string
			require.NoError(t, db.QueryRow(`SELECT `+digest+` FROM ONLY kaname.authority_module_seed_approval WHERE approval_id=$1`, id).Scan(&original))
			setDigest := `UPDATE ONLY kaname.authority_module_seed_approval SET ` + digest + `=$1 WHERE approval_id=$2`
			editApprovals(t, setDigest, "sha256:"+strings.Repeat("0", 64), id)
			t.Cleanup(func() {
				editApprovals(t, `DELETE FROM ONLY kaname.authority_module_seed_approval WHERE approval_id<>$1`, id)
				editApprovals(t, setDigest, original, id)
			})
			out, err := stageSeed(t)
			require.NoError(t, err)
			newID := readReceipt(t, out)
			require.NotEqual(t, id, newID)
			require.Equal(t, "2", approvalCount(t))
			out, err = stageSeed(t)
			require.NoError(t, err)
			require.Equal(t, newID, readReceipt(t, out))
			require.Equal(t, "2", approvalCount(t))
			require.Equal(t, before, businessRows(t))
		})
	}

	for _, test := range []struct {
		name, column, corruptedValue string
	}{
		{"effect digest", "effect_digest", "sha256:" + strings.Repeat("0", 64)},
		{"actions", "actions", `[{"kind":"upsert_group","account":"system","name":"wrong","description":"wrong"}]`},
		{"role witness", "role_witness", `{"other":{}}`},
	} {
		t.Run("reject a different "+test.name, func(t *testing.T) {
			var original string
			require.NoError(t, db.QueryRow(`SELECT `+test.column+`::text FROM ONLY kaname.authority_module_seed_approval WHERE approval_id=$1`, id).Scan(&original))
			setValue := `UPDATE ONLY kaname.authority_module_seed_approval SET ` + test.column + `=$1 WHERE approval_id=$2`
			editApprovals(t, setValue, test.corruptedValue, id)
			t.Cleanup(func() { editApprovals(t, setValue, original, id) })
			out, err := stageSeed(t)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "P1043", pgErr.Code)
			require.Empty(t, out)
			require.Equal(t, "1", approvalCount(t))
			require.Equal(t, before, businessRows(t))
		})
	}

	_, err = db.Exec(`UPDATE kaname.authority_module_seed_approval SET raw_digest = raw_digest`)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23001", pgErr.Code)
	// Retain a target read while the bundle is active, then close the bundle
	// before StageModuleSeedApproval acquires its own barrier.
	pool, err := pgxpool.New(t.Context(), dsn)
	require.NoError(t, err)
	defer pool.Close()
	repo := kanamepg.New(pool, nil)
	selected := moduleSeedApprovalOptions{gen1: true, imageOnly: true}
	docs, err := selected.loadDocuments()
	require.NoError(t, err)
	target, err := selected.target(t.Context(), repo, kanamepg.NewCatalogRepo(pool), docs.manifests)
	require.NoError(t, err)

	_, err = run(t, "close")
	require.NoError(t, err)
	staleID, err := repo.StageModuleSeedApproval(t.Context(), docs.own, kanamepg.ModuleSeedImageOwn, target)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Empty(t, staleID)
	out, err = stageSeed(t)
	require.Error(t, err, "a closed generation cannot return an old approval")
	require.Empty(t, out)
	require.Equal(t, "1", approvalCount(t))
	require.Equal(t, before, businessRows(t))
}
