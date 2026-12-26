// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type bindingPassPollTrace struct {
	query pgx.TraceQueryStartData
}

func (tr *bindingPassPollTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if tr.query.SQL == "" && strings.Contains(data.SQL, "binding_reconcile_census") {
		tr.query = data
	}
	return ctx
}

func (*bindingPassPollTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type bindingPollPlanNode struct {
	Relation  string                `json:"Relation Name"`
	Index     string                `json:"Index Name"`
	Rows      int                   `json:"Actual Rows"`
	Loops     int                   `json:"Actual Loops"`
	SharedHit int                   `json:"Shared Hit Blocks"`
	SharedIO  int                   `json:"Shared Read Blocks"`
	Plans     []bindingPollPlanNode `json:"Plans"`
}

func (n bindingPollPlanNode) visits(relation, index string) int {
	rows := 0
	if n.Relation == relation && (index == "" || n.Index == index) {
		rows = n.Rows * n.Loops
	}
	for _, child := range n.Plans {
		rows += child.visits(relation, index)
	}
	return rows
}

func explainBindingPoll(t *testing.T, r protocolRig, query string, args ...any) (bindingPollPlanNode, float64) {
	t.Helper()
	var raw []byte
	err := r.runtime.QueryRow(r.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&raw)
	require.NoError(t, err)
	var plans []struct {
		Plan bindingPollPlanNode `json:"Plan"`
		MS   float64             `json:"Execution Time"`
	}
	require.NoError(t, json.Unmarshal(raw, &plans))
	require.Len(t, plans, 1)
	return plans[0].Plan, plans[0].MS
}

func TestBindingPassPollingUsesIndexedPendingMember(t *testing.T) {
	r := writerProtocolRig(t)
	ctx := r.ctx
	const size = 8192
	const last = "synthetic-8192"
	p := seed.BindingPass{Size: size, Trigger: "periodic"}
	require.NoError(t, r.admin.QueryRow(ctx, `UPDATE kaname.binding_reconcile_schedule
		SET pass_id=gen_random_uuid(),started_at=clock_timestamp(),size=$1,trigger_name='periodic'
		WHERE kind='converge' RETURNING pass_id::text,started_at`, size).Scan(&p.ID, &p.Started))
	// A late pass with a single unfinished member after many terminal failures.
	_, err := r.admin.Exec(ctx, `INSERT INTO kaname.binding_reconcile_work (binding_id,pass_id,pass_result)
		SELECT 'synthetic-'||i,$1::uuid,CASE WHEN i<$2::int THEN 'failed' END
		FROM generate_series(1,$2::int) AS i`, p.ID, size)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `UPDATE kaname.binding_reconcile_census
		SET result='failed',finished_at=clock_timestamp() WHERE pass_id=$1::uuid AND binding_id<>$2`, p.ID, last)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `UPDATE kaname.binding_reconcile_work
		SET available_at=clock_timestamp()+interval '1 minute',lease_token=gen_random_uuid(),
		    lease_until=clock_timestamp()-interval '1 second',holder='departed-pod',lease_generation=requested
		WHERE binding_id=$1`, last)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `ANALYZE kaname.binding_reconcile_work,kaname.binding_reconcile_census`)
	require.NoError(t, err)

	cfg := r.runtime.Config()
	trace := &bindingPassPollTrace{}
	cfg.ConnConfig.Tracer = trace
	reader, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(reader.Close)
	q := kanamepg.NewBindingWorkQueue(reader, "observer")
	res, done, err := q.ReadBindingPass(ctx, p)
	require.NoError(t, err)
	require.False(t, done, "an expired lease is still pending")
	require.Equal(t, seed.BackfillResult{}, res)

	require.NotEmpty(t, trace.query.SQL)
	fast, fastMS := explainBindingPoll(t, r, trace.query.SQL, trace.query.Args...)
	slow, slowMS := explainBindingPoll(t, r, `SELECT EXISTS(SELECT FROM kaname.binding_reconcile_schedule
		WHERE kind='converge' AND pass_id=$1::uuid AND finished_at IS NULL),count(*),
		count(*) FILTER (WHERE result='converged'),count(*) FILTER (WHERE result='deferred'),
		coalesce(array_agg(binding_id ORDER BY binding_id) FILTER (WHERE result='failed'),ARRAY[]::text[])
		FROM kaname.binding_reconcile_census WHERE pass_id=$1::uuid`, p.ID)
	fastRows := fast.visits("binding_reconcile_census", "")
	slowRows := slow.visits("binding_reconcile_census", "")
	require.Equal(t, 1, fast.visits("binding_reconcile_work", "binding_reconcile_pass"))
	require.Equal(t, 1, fastRows)
	require.Equal(t, size, slowRows)
	t.Logf("pending census rows %d → %d, shared blocks %d → %d, execution %.3f → %.3f ms",
		slowRows, fastRows, slow.SharedHit+slow.SharedIO, fast.SharedHit+fast.SharedIO, slowMS, fastMS)

	bad := p
	bad.Size--
	_, done, err = q.ReadBindingPass(ctx, bad)
	require.ErrorContains(t, err, "binding pass inventory changed")
	require.False(t, done)
	_, err = r.admin.Exec(ctx, `DELETE FROM kaname.binding_reconcile_census WHERE pass_id=$1::uuid AND binding_id=$2`, p.ID, last)
	require.NoError(t, err)
	_, done, err = q.ReadBindingPass(ctx, p)
	require.ErrorContains(t, err, "binding pass inventory changed")
	require.False(t, done, "a pending work row cannot hide its missing census witness")

	// An out-of-sync pending work row cannot withhold a fully terminal census.
	_, err = r.admin.Exec(ctx, `INSERT INTO kaname.binding_reconcile_census
		(pass_id,binding_id,generation,result,finished_at) VALUES ($1::uuid,$2,1,'failed',clock_timestamp())`, p.ID, last)
	require.NoError(t, err)
	peer := kanamepg.NewBindingWorkQueue(r.runtime, "replacement-observer")
	res, done, err = peer.ReadBindingPass(ctx, p)
	require.NoError(t, err)
	require.True(t, done)
	require.True(t, res.Executed)
	require.Equal(t, size, res.BindingsExamined)
	require.Equal(t, size, res.BindingsFailed)
	require.Contains(t, res.FailedBindings, domain.AccessBindingID(last))
	require.NotEmpty(t, res.BindingFingerprint)
	replayed, done, err := q.ReadBindingPass(ctx, p)
	require.NoError(t, err)
	require.True(t, done)
	res.Executed = false
	require.Equal(t, res, replayed)
	_, err = r.admin.Exec(ctx, `UPDATE kaname.binding_reconcile_census SET result=NULL
		WHERE pass_id=$1::uuid AND binding_id=$2`, p.ID, last)
	require.NoError(t, err)
	_, done, err = q.ReadBindingPass(ctx, p)
	require.ErrorContains(t, err, "binding census incomplete after publication")
	require.False(t, done)

	bad.ID = "invalid-uuid"
	_, done, err = q.ReadBindingPass(ctx, bad)
	bindingVerificationSQLState(t, err, "22P02")
	require.False(t, done)

	cancelled, stop := context.WithCancel(ctx)
	stop()
	_, done, err = q.ReadBindingPass(cancelled, p)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, done)
}
