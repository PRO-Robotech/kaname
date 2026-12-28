// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"sync/atomic"
)

// OperationReadiness checks the primary on every probe. During a managed
// handoff a new Pod must serve permitted reads before the operator can
// collect the complete cohort. A legacy upgrade can also pause mail and
// audit until owner review. Only a locally bound, unsealed primary may
// report this mode. This probe never grants admission to a command. Once
// active, even the initial read-only state is no longer sufficient.
func (r *OperationRepo) OperationReadiness(binding string) func(context.Context) error {
	var activated atomic.Bool
	return func(ctx context.Context) error {
		var active, preparing bool
		err := r.pool.QueryRow(ctx, `
SELECT p.leased AND NOT p.pending AND NOT p.response_review_pending
           AND p.operation_approved_epoch IS NOT DISTINCT FROM p.operation_epoch,
       $1::text<>'' AND NOT (p.pending AND p.leased) AND p.response_review_pending AND p.operation_approved_epoch IS NULL
FROM ONLY kaname.delivery_protocol p
WHERE p.singleton AND p.operation_seal IS NULL AND p.operation_attachment <> ''
  AND ($1::text='' OR p.operation_attachment COLLATE "C"=$1)
  AND (p.operation_instance, p.operation_timeline) =
      (SELECT instance_id, primary_timeline FROM kaname.operation_execution_instance)`, binding).Scan(&active, &preparing)
		if err != nil {
			return err
		}
		if active {
			activated.Store(true)
			return nil
		}
		if preparing && !activated.Load() {
			return nil
		}
		return errors.New("operation admission is closed")
	}
}
