// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A later success or a malformed diagnostic must not erase an earlier
// failure from the census. SQL returns only counts over bounded labels.
func TestBindingFailureObservationCategories(t *testing.T) {
	r := writerProtocolRig(t)
	_, err := r.admin.Exec(r.ctx, `
        INSERT INTO kaname.binding_reconcile_observation
        (binding_id,generation,worker,claimed_at,queued_at,outcome,recovered,attempts,
            pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
        SELECT 'private-binding',1,'private-pod',now(),now(),v.outcome,false,v.attempts::jsonb,1,10,0,0,0
        FROM (VALUES
            ('failed','[{"path":"accounts","conflict":"scope"},{"path":"global","failure":"54000"}]'),
            ('failed','[{"path":"snapshot","conflict":"snapshot"}]'),
            ('failed','[{"path":"private-path","failure":40001}]'),
            ('failed','[]'),
            ('deferred','[{"path":"accounts"}]'),
            ('converged','[{"path":"legacy"}]')) v(outcome,attempts)`)
	require.NoError(t, err)
	query, err := os.ReadFile("../../../../operator/test/kind/binding-observations.sql")
	require.NoError(t, err)
	var totals struct {
		Ack       int `json:"acknowledgements"`
		Unmatched int `json:"unmatched"`
		Confirmed int `json:"confirmed"`
		Distinct  int `json:"distinct_receipts"`
		Failures  struct {
			Failed   int            `json:"failed"`
			Deferred int            `json:"deferred"`
			Reasons  map[string]int `json:"by_reason"`
			Paths    map[string]int `json:"by_path"`
		} `json:"failure_observations"`
	}
	require.NoError(t, r.runtime.QueryRow(r.ctx, string(query), int64(0), time.Now().Add(time.Minute).UnixNano()).Scan(&totals))
	require.Equal(t, 6, totals.Ack)
	require.Equal(t, 6, totals.Unmatched)
	require.Zero(t, totals.Confirmed)
	require.Equal(t, 1, totals.Distinct)
	require.Equal(t, 4, totals.Failures.Failed)
	require.Equal(t, 1, totals.Failures.Deferred)
	require.Equal(t, map[string]int{"global": 1, "snapshot": 1, "accounts": 0, "legacy": 0, "missing": 1, "other": 1}, totals.Failures.Paths)
	require.Equal(t, map[string]int{"snapshot": 1, "scope": 0, "clock": 0, "40001": 0, "40P01": 0, "54000": 1, "55P03": 0, "57014": 0,
		"42501": 0, "22023": 0, "23505": 0, "deadline": 0, "missing": 1, "other": 1}, totals.Failures.Reasons)
}
