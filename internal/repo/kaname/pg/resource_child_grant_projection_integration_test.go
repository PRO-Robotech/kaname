// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestUserChildHeldGrantProjectionMatchesInventoryAtFinalClock(t *testing.T) {
	r, owner, scene, principal := childStageFixture(t)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('project',$1,'account','account:'||$2::text) ON CONFLICT DO NOTHING`, scene.Project, scene.Account)
	require.NoError(t, err)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	fullContractActivate(t, r)
	lease, err := r.admin.Acquire(r.ctx)
	require.NoError(t, err)
	defer lease.Release()
	in := kaname.UserChildRegistrationInput{ResourceType: "childstage.child", ResourceID: "container-one/held-grant-projection"}
	got, err := kanamepg.ProbeUserChildHeldGrantProjection(r.ctx, lease.Conn(), r.bundle, in, principal)
	require.NoError(t, err)
	require.True(t, got.Rechecked)
	require.True(t, got.CurrentRoleHolder)
	require.Equal(t, "create", got.SelectedOutcome)
	require.False(t, got.DecisionAt.IsZero())
	require.True(t, got.DecisionAt.Equal(got.SelectedVersion))
	require.Positive(t, got.BranchCount)
	var child, receipt bool
	require.NoError(t, lease.QueryRow(r.ctx, `SELECT
 EXISTS(SELECT 1 FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$2),
 EXISTS(SELECT 1 FROM kaname.authority_child_creation WHERE child_type=$1 AND child_id=$2)`,
		in.ResourceType, in.ResourceID).Scan(&child, &receipt))
	require.False(t, child)
	require.False(t, receipt)
}

func TestUserChildHeldGrantProjectionRequiresOwnerAndUnopenedFinalAttempt(t *testing.T) {
	r, envelope := childHeldPreparationFixture(t, false)
	var proposal struct {
		Intent json.RawMessage `json:"intent"`
	}
	require.NoError(t, json.Unmarshal(envelope, &proposal))
	var runtimeCanRead bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,
 'kaname._authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer)','EXECUTE')`).Scan(&runtimeCanRead))
	require.False(t, runtimeCanRead)
	const inspect = `SELECT kaname._authority_child_registration_grant_projection_v1($1::jsonb,$2,$3,$4)`
	// Use an implicit transaction for the unopened probe. Entry below needs
	// a fresh transaction with no xid or non-read relation/advisory locks.
	_, err := r.admin.Exec(r.ctx, inspect, proposal.Intent, 100000, 4096, 8388608)
	var refused *pgconn.PgError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "42501", refused.Code)
	tx, err := r.admin.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	denied := func(code string, intent json.RawMessage, rows, reads, size int) {
		t.Helper()
		savepoint, err := tx.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { require.NoError(t, savepoint.Rollback(context.WithoutCancel(r.ctx))) }()
		_, err = savepoint.Exec(r.ctx, inspect, intent, rows, reads, size)
		var pe *pgconn.PgError
		require.ErrorAs(t, err, &pe)
		require.Equal(t, code, pe.Code)
	}
	identity := r.bundle.Identity()
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_resource_source_enter_v3(
 'global',ARRAY[]::text[],'[]'::jsonb,$1,$2,$3)`, identity.ModelID, identity.CatalogID, identity.ProjectorVersion)
	require.NoError(t, err)
	var rows, reads int
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT logical_rows,logical_reads
 FROM kaname._authority_child_registration_prepare_v1($1::jsonb,100000,4096)`, envelope).Scan(&rows, &reads))
	denied("42501", proposal.Intent, 100000, 4096, 8388608)
	var decisionAt time.Time
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT decision_at,logical_rows,logical_reads
 FROM kaname._authority_child_registration_finalize_v1($1::jsonb,100000,4096)`, proposal.Intent).Scan(&decisionAt, &rows, &reads))
	var different json.RawMessage
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT jsonb_set($1::jsonb,'{resource_id}',to_jsonb('container-one/other'::text))`,
		proposal.Intent).Scan(&different))
	denied("42501", different, 100000, 4096, 8388608)
	denied("54000", proposal.Intent, 1, 4096, 8388608)
	denied("54000", proposal.Intent, 100000, 4096, 1)
	var raw []byte
	require.NoError(t, tx.QueryRow(r.ctx, inspect, proposal.Intent, 100000, 4096, 8388608).Scan(&raw))
	var result map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &result))
	var selectedAt time.Time
	require.NoError(t, json.Unmarshal(result["decision_at"], &selectedAt))
	require.True(t, selectedAt.Equal(decisionAt))
	require.JSONEq(t, `"create"`, string(result["outcome"]))
	require.NotContains(t, result, "commands")
	require.NotContains(t, result, "writes")
	var keptFinal bool
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT state='final' AND writes='[]'::jsonb
 AND NOT registration_program_claimed FROM pg_temp.kaname_authority_resource_manifest`).Scan(&keptFinal))
	require.True(t, keptFinal)
}
