// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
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
	require.NoError(t, admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000,
		(SELECT count(*) FROM public.goose_db_version WHERE is_applied AND version_id>0)`).Scan(&version, &migrations))
	require.Equal(t, 16, version)
	require.Equal(t, 199, migrations)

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
		require.JSONEq(t, want, string(got))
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
	const sweep = `[{"worker":"current","verifier":"v4","sweep":true}]`
	const p8 = `[{"worker":"current","verifier":"v4","sweep":false}]`
	const pending = `"pending"`
	const invalid = `"invalid"`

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
	ack(t, claim(t, ""))
	require.NoError(t, peer.RequestBinding(ctx, binding, 10003))
	check(t, admin, later, sweep) // The unchanged, completed P8 still bounds this sweep.

	for _, tc := range []struct {
		name   string
		mutate string
		ticket []byte
	}{
		{"missing_p8_census", `DELETE FROM kaname.binding_reconcile_census WHERE binding_id=$1`, absorbed},
		{"missing_preceding_census", `DELETE FROM kaname.binding_reconcile_census WHERE binding_id=$1`, later},
		{"different_transaction", `UPDATE kaname.binding_reconcile_census SET result=result WHERE binding_id=$1`, absorbed},
		{"wrong_generation", `UPDATE kaname.binding_reconcile_census SET observed_generation=observed_generation+10 WHERE binding_id=$1`, absorbed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := admin.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			changed, err := tx.Exec(ctx, tc.mutate, binding)
			require.NoError(t, err)
			require.EqualValues(t, 1, changed.RowsAffected())
			check(t, tx, tc.ticket, invalid)
		})
	}
	t.Run("other_worker", func(t *testing.T) {
		tx, err := admin.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		// Change only the observation identified by this receipt. Older and
		// later sweeps must still be readable on the same binding.
		changed, err := tx.Exec(ctx, `UPDATE kaname.binding_reconcile_observation o SET worker='other'
			FROM kaname.binding_reconcile_completion c
			WHERE c.binding_id=$1 AND c.generation=$2
			  AND (o.binding_id,o.generation,o.claimed_at,o.worker)=(c.binding_id,c.generation,c.claimed_at,c.worker)`,
			binding, inPass.Generation)
		require.NoError(t, err)
		require.EqualValues(t, 1, changed.RowsAffected())
		check(t, tx, absorbed, invalid)
		check(t, tx, later, sweep)
		require.NoError(t, tx.Rollback(ctx))
		check(t, admin, absorbed, p8)
	})
}
