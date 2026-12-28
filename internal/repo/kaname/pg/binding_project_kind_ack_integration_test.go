// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestBindingProjectKindAckOrigins(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, _ := historicalMigrationStage(t, "_binding_account_certificate.sql")
	ctx, admin, _ := authorityTestDB(t, stage)
	var version, migrations int
	var latest int64
	require.NoError(t, admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000,
		count(*), max(version_id) FROM public.goose_db_version
		WHERE is_applied AND version_id>0`).Scan(&version, &migrations, &latest))
	require.Equal(t, 16, version)
	require.Equal(t, 207, migrations)
	require.Equal(t, int64(20261228044323), latest)

	requestSQL, err := os.ReadFile("../../../../operator/test/kind/pg-project-request.sql")
	require.NoError(t, err)
	ackSQL, err := os.ReadFile("../../../../operator/test/kind/pg-project-ack.sql")
	require.NoError(t, err)

	const email = "aa-0123456789ab-queue@kaname.example.test"
	user, account := kac127SeedUserAndAccount(t, ctx, admin, "kindack")
	project := ids.NewID(domain.PrefixProject)
	binding := domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
	_, err = admin.Exec(ctx, `WITH email AS (
		UPDATE kaname.users SET email=$1 WHERE id=$2
	), project AS (
		INSERT INTO kaname.projects(id,account_id,name) VALUES ($3,$4,'default')
	), binding AS (
		INSERT INTO kaname.access_bindings(id,subject_type,subject_id,role_id,resource_type,resource_id,scope)
		VALUES ($5,'user',$2,$6,'project',$3,3)
		RETURNING id,subject_type,subject_id,resource_type,resource_id
	), subject AS (
		INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id,resource_type,resource_id)
		SELECT id,subject_type,subject_id,resource_type,resource_id FROM binding
	), fact AS (
		INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('project',$3,'admin','user:'||$2)
	)
	INSERT INTO kaname.access_binding_emitted_tuples
		(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
	VALUES ($5,'','','user:'||$2,'admin','project:'||$3,'binding'),
	       ($5,'iam.project',$3,'user:'||$2,'admin','project:'||$3,'member')`,
		email, user, project, account, binding, domain.ClusterAdminRoleID)
	require.NoError(t, err)

	worker := kanamepg.NewBindingWorkQueue(admin, "current")
	peer := kanamepg.NewBindingWorkQueue(admin, "peer")
	submit := func(t *testing.T) []byte {
		t.Helper()
		var ticket []byte
		require.NoError(t, admin.QueryRow(ctx, string(requestSQL), `["`+email+`"]`).Scan(&ticket))
		require.NotEmpty(t, ticket)
		return ticket
	}
	type queryer interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	check := func(t *testing.T, db queryer, ticket []byte, want string) {
		t.Helper()
		var got []byte
		require.NoError(t, db.QueryRow(ctx, string(ackSQL), ticket).Scan(&got))
		var submitted map[string]struct {
			Ordinal    int
			Generation string
		}
		require.NoError(t, json.Unmarshal(ticket, &submitted))
		require.Len(t, submitted, 1)
		entry, ok := submitted[string(binding)]
		require.True(t, ok)
		require.Equal(t, 1, entry.Ordinal)
		require.NotEmpty(t, entry.Generation)
		require.JSONEq(t, fmt.Sprintf(`[{"ordinal":1,"generation":%q,%s}]`, entry.Generation, want), string(got))
	}
	claim := func(t *testing.T, pass string) seed.BindingClaim {
		t.Helper()
		c, err := worker.ClaimBinding(ctx, time.Minute)
		require.NoError(t, err)
		require.Equal(t, binding, c.ID)
		require.Equal(t, pass, c.Pass)
		var phase time.Duration
		c.Observation = &seed.BindingObservation{Attempts: []seed.BindingAttemptTiming{{
			Path: "global", ProjectVerifier: "v4",
			Staged: &seed.BindingStageTiming{EpochGuard: &phase}, ApplyPhases: &seed.BindingApplyTiming{Commit: &phase},
		}}}
		return c
	}
	ack := func(t *testing.T, c seed.BindingClaim) {
		t.Helper()
		outcome, err := worker.AcknowledgeBinding(ctx, c, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.Equal(t, seed.BindingConvergeOutcomeConverged, outcome)
	}
	const sweep = `"worker":"current","verifier":"v4","source":"selector","status":"converged"`
	const p8 = `"worker":"current","verifier":"v4","source":"p8","status":"converged"`
	const pending = `"worker":null,"verifier":null,"source":"unresolved","status":"pending"`
	const invalidOrigin = `"worker":"current","verifier":"v4","source":"unresolved","status":"invalid_origin"`
	const invalidP8Origin = `"worker":"current","verifier":"v4","source":"p8","status":"invalid_origin"`
	const invalidP8Receipt = `"worker":"current","verifier":null,"source":"p8","status":"invalid_receipt"`

	first := submit(t)
	check(t, admin, first, pending)
	require.NoError(t, peer.RequestBinding(ctx, binding, 10001))
	ack(t, claim(t, ""))
	check(t, admin, first, sweep)
	require.NoError(t, peer.RequestBinding(ctx, binding, 10002))
	check(t, admin, first, sweep)

	older := submit(t)
	inflight := claim(t, "")
	pass, err := peer.StartBindingPass(ctx, "periodic", time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, pass.ID)
	// Leave unrelated baseline bindings in the census while the consumers
	// claim the requested fixture. Regular queue selection skips their locks.
	unrelated, err := admin.Begin(ctx)
	require.NoError(t, err)
	defer unrelated.Rollback(ctx)
	_, err = unrelated.Exec(ctx, `SELECT 1 FROM kaname.binding_reconcile_work WHERE binding_id<>$1 FOR UPDATE`, binding)
	require.NoError(t, err)
	var planned int64
	require.NoError(t, admin.QueryRow(ctx, `SELECT p.generation FROM kaname.binding_reconcile_work w
		JOIN kaname.binding_reconcile_census p USING (pass_id,binding_id)
		WHERE w.binding_id=$1 AND w.pass_id=$2::uuid AND w.pass_result IS NULL`, binding, pass.ID).Scan(&planned))
	require.Greater(t, planned, inflight.Generation)
	ack(t, inflight)
	check(t, admin, older, sweep)

	absorbed := submit(t)
	check(t, admin, absorbed, pending)
	inPass := claim(t, pass.ID)
	unauthorized := inPass
	unauthorized.Token = "00000000-0000-0000-0000-000000000001"
	outcome, err := peer.AcknowledgeBinding(ctx, unauthorized, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.Empty(t, outcome)
	check(t, admin, absorbed, pending)
	ack(t, inPass)
	check(t, admin, absorbed, p8)
	later := submit(t)
	check(t, admin, absorbed, p8) // The archival witness survives a queue write.
	laterClaim := claim(t, "")
	ack(t, laterClaim)
	require.NoError(t, peer.RequestBinding(ctx, binding, 10003))
	check(t, admin, later, sweep) // The unchanged, completed P8 still bounds this sweep.

	for _, tc := range []struct {
		name   string
		mutate string
		ticket []byte
		want   string
	}{
		{"missing_p8_census", `DELETE FROM kaname.binding_reconcile_census WHERE binding_id=$1`, absorbed, invalidOrigin},
		{"missing_preceding_census", `DELETE FROM kaname.binding_reconcile_census WHERE binding_id=$1`, later, invalidOrigin},
		{"different_transaction", `UPDATE kaname.binding_reconcile_census SET result=result WHERE binding_id=$1`, absorbed, invalidP8Origin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := admin.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			changed, err := tx.Exec(ctx, tc.mutate, binding)
			require.NoError(t, err)
			require.EqualValues(t, 1, changed.RowsAffected())
			check(t, tx, tc.ticket, tc.want)
		})
	}

	beginP8WitnessTx := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := admin.Begin(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		// Rewriting the three fixture rows without changing their values gives
		// them the same xmin as the subsequent single-field update in this tx.
		var completions, censusRows, observations int
		require.NoError(t, tx.QueryRow(ctx, `WITH receipt AS (
			UPDATE kaname.binding_reconcile_completion SET outcome=outcome
			WHERE binding_id=$1 AND generation=$2
			RETURNING binding_id,generation,claimed_at,worker
		), census AS (
			UPDATE kaname.binding_reconcile_census p SET result=p.result
			FROM receipt c
			WHERE (p.binding_id,p.observed_generation)=(c.binding_id,c.generation) AND p.pass_id=$3::uuid
			RETURNING 1
		), observation AS (
			UPDATE kaname.binding_reconcile_observation o SET attempts=o.attempts
			FROM receipt c
			WHERE (o.binding_id,o.generation,o.claimed_at,o.worker)=(c.binding_id,c.generation,c.claimed_at,c.worker)
			RETURNING 1
		)
		SELECT (SELECT count(*) FROM receipt),(SELECT count(*) FROM census),(SELECT count(*) FROM observation)`,
			binding, inPass.Generation, pass.ID).Scan(&completions, &censusRows, &observations))
		require.Equal(t, 1, completions)
		require.Equal(t, 1, censusRows)
		require.Equal(t, 1, observations)
		check(t, tx, absorbed, p8)
		return tx
	}

	t.Run("wrong_generation", func(t *testing.T) {
		tx := beginP8WitnessTx(t)
		require.Greater(t, laterClaim.Generation, inPass.Generation)
		rows, err := tx.Query(ctx, `UPDATE kaname.binding_reconcile_census p SET observed_generation=$4
			FROM kaname.binding_reconcile_completion c
			WHERE c.binding_id=$1 AND c.generation=$2
			  AND (p.binding_id,p.observed_generation)=(c.binding_id,c.generation) AND p.pass_id=$3::uuid
			RETURNING p.xmin=c.xmin`, binding, inPass.Generation, pass.ID, laterClaim.Generation)
		require.NoError(t, err)
		sameXID, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[bool])
		require.NoError(t, err)
		require.True(t, sameXID, "census and receipt must have the same xmin")
		check(t, tx, absorbed, invalidOrigin)
		require.NoError(t, tx.Rollback(ctx))
		check(t, admin, absorbed, p8)
	})

	t.Run("other_worker", func(t *testing.T) {
		tx := beginP8WitnessTx(t)
		check(t, tx, later, sweep)
		rows, err := tx.Query(ctx, `UPDATE kaname.binding_reconcile_observation o SET worker='other'
			FROM kaname.binding_reconcile_completion c
			WHERE c.binding_id=$1 AND c.generation=$2
			  AND (o.binding_id,o.generation,o.claimed_at,o.worker)=(c.binding_id,c.generation,c.claimed_at,c.worker)
			RETURNING o.xmin=c.xmin`, binding, inPass.Generation)
		require.NoError(t, err)
		sameXID, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[bool])
		require.NoError(t, err)
		require.True(t, sameXID, "observation and receipt must have the same xmin")
		check(t, tx, absorbed, invalidP8Receipt)
		check(t, tx, later, sweep)
		require.NoError(t, tx.Rollback(ctx))
		check(t, admin, absorbed, p8)
	})
}
