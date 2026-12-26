// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"
	"time"
)

// BindingPassDelay measures time to the next periodic pass on the primary's
// clock. An absent pass or an unfinished pass is immediately available for
// planning or observation. StartBindingPass rechecks admission under the lock.
func (q *BindingWorkQueue) BindingPassDelay(ctx context.Context, interval time.Duration) (time.Duration, error) {
	var delay time.Duration
	err := q.pool.QueryRow(ctx, `SELECT CASE
        WHEN started_at IS NULL OR (pass_id IS NOT NULL AND finished_at IS NULL) THEN interval '0'
        ELSE greatest(interval '0', least($1::interval, started_at+$1::interval-clock_timestamp()))
        END FROM kaname.binding_reconcile_schedule WHERE kind='converge'`, interval).Scan(&delay)
	if err != nil {
		return 0, fmt.Errorf("read binding pass schedule: %w", err)
	}
	return delay, nil
}
