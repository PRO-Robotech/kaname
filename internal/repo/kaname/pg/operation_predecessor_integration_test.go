// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestOperationExecutionApprovedPredecessor(t *testing.T) {
	requireAbsent := func(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, wantLiveSeal *string) {
		t.Helper()
		var liveSeal, previousWriter *string
		require.NoError(t, runtime.QueryRow(ctx, `SELECT live_seal::text,previous_writer
			FROM kaname.operation_execution_instance`).Scan(&liveSeal, &previousWriter))
		require.Equal(t, wantLiveSeal, liveSeal)
		require.Nil(t, previousWriter)
	}

	t.Run("source-without-receipt", func(t *testing.T) {
		ctx, owner, runtime := secretSweepDatabase(t)
		setOperationRecoveryGate(t, ctx, owner, false)
		var activeSource bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT p.operation_approved_epoch=p.operation_epoch
			AND p.operation_timeline=i.primary_timeline AND p.operation_seal IS NULL
			AND NOT EXISTS (SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt)
			FROM ONLY kaname.delivery_protocol p CROSS JOIN kaname.operation_execution_instance i
			WHERE p.singleton AND NOT p.response_review_pending`).Scan(&activeSource))
		require.True(t, activeSource)
		requireAbsent(t, ctx, runtime, nil)
	})

	for _, tc := range []struct {
		name    string
		flushed bool
	}{
		{"pending-before-wal-flush", false},
		{"pending-after-wal-flush", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, owner, runtime := secretSweepDatabase(t)
			setOperationRecoveryGate(t, ctx, owner, false)
			var seal string
			require.NoError(t, owner.QueryRow(ctx, `WITH receipt AS (
				INSERT INTO kaname_reconcile.operation_transfer_receipt (
					seal,database_name,database_oid,owner_oid,instance_id,operation_epoch,attachment,generation,
					ledger_stamp,source_timeline,source_started_at,source_address,source_port,flush_lsn,
					boundary_started_at,live_switchover
				)
				SELECT gen_random_uuid(),d.datname,d.oid,d.datdba,p.operation_instance,p.operation_epoch,
					p.operation_attachment,p.generation,repeat('0',64),p.operation_timeline,pg_postmaster_start_time(),
					coalesce(host(inet_server_addr()),''),coalesce(inet_server_port(),0),
					CASE WHEN $1::boolean THEN pg_current_wal_flush_lsn() END,
					CASE WHEN $1 THEN pg_postmaster_start_time() END,true
				FROM ONLY kaname.delivery_protocol p JOIN pg_database d ON d.datname=current_database()
				WHERE p.singleton
				RETURNING seal
			)
			UPDATE ONLY kaname.delivery_protocol p
			SET leased=false,pending=false,operation_seal=receipt.seal,
				response_review_pending=true,operation_approved_epoch=NULL
			FROM receipt WHERE p.singleton RETURNING p.operation_seal::text`, tc.flushed).Scan(&seal))
			require.NotEmpty(t, seal)
			requireAbsent(t, ctx, runtime, &seal)
		})
	}

	for _, name := range []string{"other-primary", "reversed-timelines", "physical-restore"} {
		t.Run(name, func(t *testing.T) {
			ctx, owner, runtime := secretSweepDatabase(t)
			setOperationRecoveryGate(t, ctx, owner, false)
			var primary string
			require.NoError(t, runtime.QueryRow(ctx, `SELECT primary_timeline FROM kaname.operation_execution_instance`).Scan(&primary))
			timeline, err := strconv.ParseUint(primary, 16, 32)
			require.NoError(t, err)
			require.Positive(t, timeline)
			require.Less(t, timeline, uint64(0xffffffff))
			next := fmt.Sprintf("%08X", timeline+1)
			source, target := primary, primary
			switch name {
			case "other-primary":
				target = next
				// The receipt and copied approval agree about their writer.
				// The connected server still reports its original timeline.
				tag, err := owner.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
					SET operation_timeline=$1 WHERE singleton`, target)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			case "reversed-timelines":
				source = next
			case "physical-restore":
				// A physical restore can complete on the same timeline.
			}

			tag, err := owner.Exec(ctx, `INSERT INTO kaname_reconcile.operation_transfer_receipt (
				seal,database_name,database_oid,owner_oid,instance_id,operation_epoch,attachment,generation,
				ledger_stamp,source_timeline,source_started_at,source_address,source_port,flush_lsn,boundary_started_at,
				target_timeline,target_started_at,restore_kind,restore_evidence,restore_instance,restore_epoch,restore_attachment
			)
			SELECT gen_random_uuid(),d.datname,d.oid,d.datdba,p.operation_instance,p.operation_epoch,
				p.operation_attachment,p.generation,repeat('0',64),$1,pg_postmaster_start_time()-interval '1 second',
				coalesce(host(inet_server_addr()),''),coalesce(inet_server_port(),0),pg_current_wal_flush_lsn(),
				pg_postmaster_start_time()-interval '1 second',
				$2,pg_postmaster_start_time(),CASE WHEN $3::boolean THEN 'physical' END,
				CASE WHEN $3 THEN repeat('0',64) END,CASE WHEN $3 THEN p.operation_instance END,
				CASE WHEN $3 THEN gen_random_uuid() END,
				CASE WHEN $3 THEN CASE WHEN p.operation_attachment=repeat('1',64)
					THEN repeat('2',64) ELSE repeat('1',64) END END
			FROM ONLY kaname.delivery_protocol p JOIN pg_database d ON d.datname=current_database()
			WHERE p.singleton`, source, target, name == "physical-restore")
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			requireAbsent(t, ctx, runtime, nil)
		})
	}
}
