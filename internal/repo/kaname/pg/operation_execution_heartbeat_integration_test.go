// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

type operationHeartbeatTrace struct {
	waitProbes atomic.Int64
}

func (tr *operationHeartbeatTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.Contains(query.SQL, "AND o.execution_due_at=$7") {
		tr.waitProbes.Add(1)
	}
	return ctx
}

func (*operationHeartbeatTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestOperationExecutionHeartbeatRejectsOtherClosures(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	cfg := runtime.Config()
	trace := &operationHeartbeatTrace{}
	cfg.ConnConfig.Tracer = trace
	ops := operationRecoveryRepo(t, openSecretSweepReplica(t, cfg))
	setOperationRecoveryGate(t, ctx, owner, false)
	metadata := secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "synthetic"})
	attempts := map[string]shared.OperationExecution{}
	for _, id := range []string{"live", "expired", "other-token", "terminal", "cancelled", "other-epoch"} {
		insertOperationRecovery(t, ctx, owner, id, metadata)
		attempt := ops.NewOperationExecution(id)
		claimed, err := attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.True(t, claimed)
		attempts[id] = attempt
	}
	require.NoError(t, attempts["terminal"].MarkError(ctx, "terminal", &rpcstatus.Status{
		Code: int32(codes.Unavailable), Message: "fixture terminal failure",
	}))
	require.NoError(t, ops.Cancel(ctx, "cancelled"))
	_, err := owner.Exec(ctx, `WITH sample AS (SELECT clock_timestamp() AS at)
		UPDATE ONLY kaname.operations SET execution_started_at=sample.at-interval '30 seconds',
		  execution_due_at=sample.at-interval '1 second' FROM sample WHERE id='expired';
		UPDATE ONLY kaname.operations SET execution_token=gen_random_uuid() WHERE id='other-token';
		UPDATE ONLY kaname.operations SET execution_epoch=gen_random_uuid() WHERE id='other-epoch'`)
	require.NoError(t, err)

	reject := func(t *testing.T, id string) {
		t.Helper()
		before := readOperationExecution(t, ctx, owner, id)
		probes := trace.waitProbes.Load()
		heartbeat, ok := attempts[id].(interface {
			HeartbeatExecution(context.Context) (bool, error)
		})
		require.True(t, ok)
		alive, err := heartbeat.HeartbeatExecution(ctx)
		require.NoError(t, err)
		require.False(t, alive)
		require.Equal(t, probes, trace.waitProbes.Load(), "a definitive loss must stop before any retry")
		require.Equal(t, before, readOperationExecution(t, ctx, owner, id))
	}
	setOperationRecoveryGate(t, ctx, owner, true)
	t.Run("review-without-seal", func(t *testing.T) { reject(t, "live") })

	// The same protocol fields are used for an isolated switch or restore.
	// Only the owner can see this receipt; the runtime gets its live marker.
	_, err = owner.Exec(ctx, `WITH receipt AS (
		INSERT INTO kaname_reconcile.operation_transfer_receipt (
		  seal,database_name,database_oid,owner_oid,instance_id,operation_epoch,attachment,generation,ledger_stamp,
		  source_timeline,source_started_at,source_address,source_port,live_switchover
		) SELECT gen_random_uuid(),d.datname,d.oid,d.datdba,p.operation_instance,p.operation_epoch,
		  p.operation_attachment,p.generation,repeat('0',64),p.operation_timeline,pg_postmaster_start_time(),
		  coalesce(host(inet_server_addr()),''),coalesce(inet_server_port(),0),false
		FROM pg_database d CROSS JOIN ONLY kaname.delivery_protocol p WHERE d.datname=current_database() AND p.singleton
		RETURNING seal
	)
	UPDATE ONLY kaname.delivery_protocol p
	SET leased=false,pending=false,operation_seal=receipt.seal
	FROM receipt WHERE p.singleton`)
	require.NoError(t, err)
	t.Run("isolated-seal", func(t *testing.T) { reject(t, "live") })

	_, err = owner.Exec(ctx, `UPDATE ONLY kaname_reconcile.operation_transfer_receipt SET live_switchover=true
		WHERE target_timeline IS NULL`)
	require.NoError(t, err)
	var liveSeal bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT i.live_seal=p.operation_seal FROM ONLY kaname.delivery_protocol p
		JOIN kaname.operation_execution_instance i ON i.instance_id=p.operation_instance WHERE p.singleton`).Scan(&liveSeal))
	require.True(t, liveSeal, "the negative controls must observe the very same live seal")
	for _, id := range []string{"expired", "other-token", "terminal", "cancelled", "other-epoch"} {
		t.Run(id, func(t *testing.T) { reject(t, id) })
	}
}
