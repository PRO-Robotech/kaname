// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
)

func TestIntegration_WorkloadSIEMLastSlotAndIndependentReceipts(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, setupTestDB(t))
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	store := auditdelivery.NewPGOutboxStore(pool)
	_, _, err = store.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	before, err := store.PendingCount(ctx)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE kaname.workload_siem_budget SET max_depth = pending + 2, emergency_reserve = 1`)
	require.NoError(t, err)
	insert := func(id string) error {
		_, err := pool.Exec(ctx, `INSERT INTO kaname.audit_outbox(id, event_type, event_payload)
                            VALUES ($1,'iam.workload_federation.token_exchanged','{}')`, id)
		return err
	}
	check := func(want int64) {
		t.Helper()
		var depth int64
		require.NoError(t, pool.QueryRow(ctx, `SELECT pending FROM kaname.workload_siem_budget`).Scan(&depth))
		require.Equal(t, want, depth)
		real, err := store.PendingCount(ctx)
		require.NoError(t, err)
		require.Equal(t, real, depth)
	}
	first, second := "evt_1111111111111111111122", "evt_2222222222222222222233"
	ch := make(chan error, 1)
	go func() { ch <- insert(first) }()
	e2 := insert(second)
	e1 := <-ch
	if e1 != nil {
		first, second = second, first
		e1, e2 = e2, e1
	}
	require.NoError(t, e1)
	require.ErrorContains(t, e2, "SQLSTATE 53000")
	check(before + 1)

	other := auditdelivery.NewPGOutboxStoreForSink(pool, "observer")
	_, _, err = other.EnsureSIEMBudget(ctx)
	require.Error(t, err)
	ack := func(sink string) map[string]auditdelivery.DeliveryReceipt {
		return map[string]auditdelivery.DeliveryReceipt{first: {Sink: sink, Stream: "audit", ReceiptID: "receipt-" + sink, ChecksumSHA256: strings.Repeat("a", 64), AcknowledgedAt: time.Now().UTC()}}
	}
	require.NoError(t, other.MarkDelivered(ctx, ack("observer")))
	require.NoError(t, store.MarkRetry(ctx, first, time.Now().UTC(), "retry"))
	require.ErrorContains(t, insert(second), "SQLSTATE 53000")
	check(before + 1)
	for range 2 {
		require.NoError(t, store.MarkDelivered(ctx, ack("siem")))
		check(before)
	}
	require.NoError(t, insert(second))
	check(before + 1)
	// An unchanged keyset can still be confirmed while admission is closed.
	// Otherwise an unrelated provider would go stale during an SIEM outage.
	const renewalID = "evt_3333333333333333333344"
	_, err = pool.Exec(ctx, `INSERT INTO kaname.audit_outbox(id, event_type, event_payload)
                            VALUES ($1,'iam.workload_federation.keyset_confirmed','{}')`, renewalID)
	require.NoError(t, err)
	check(before + 2)
	_, err = pool.Exec(ctx, `DELETE FROM kaname.audit_outbox WHERE id=$1`, renewalID)
	require.NoError(t, err)
	check(before + 1)

	// Retention of acknowledged records cascades to receipts. Deleting a
	// pending row also releases exactly one place, even after a restart.
	_, err = pool.Exec(ctx, `DELETE FROM kaname.audit_outbox WHERE id=$1`, first)
	require.NoError(t, err)
	check(before + 1)
	_, err = pool.Exec(ctx, `DELETE FROM kaname.audit_outbox WHERE id=$1`, second)
	require.NoError(t, err)
	check(before)
	require.NoError(t, insert(first))
	require.NoError(t, store.MarkDelivered(ctx, ack("siem")))
	_, err = pool.Exec(ctx, `TRUNCATE kaname.audit_outbox_sink_deliveries`)
	require.NoError(t, err)
	check(before + 1)
	_, err = pool.Exec(ctx, `TRUNCATE kaname.audit_outbox CASCADE`)
	require.NoError(t, err)
	check(0)
}
