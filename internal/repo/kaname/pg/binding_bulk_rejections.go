// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

func (s *bindingSequenceCapture) findRejectionBatchCapability(ctx context.Context) error {
	if err := chargeNativePolicyBudget(s.parents.source.budget, 1, 1); err != nil {
		return err
	}
	// Check the paired routines before signed entry. Their bodies are fixed by
	// migration 20261226050000. Earlier schemas use ordinary command replay.
	return s.parents.tx.QueryRow(ctx, `SELECT count(*)=2 FROM (VALUES
    ('kaname.authority_binding_stage_capture_rejections_v1(text,integer,integer)', 'b1500fa7956ebc7df9450bf23170dfc82d5f75f3bd0a64b9bf304177086e52bf'),
    ('kaname.authority_binding_stage_apply_rejections_v1(text,integer,integer)', 'fbfc2e5c56367402db578078977dbbe12de1501ef82cc20583e886f7c2cb87db')
) expected(signature,body_sha)
JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(expected.signature)
JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
  AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
  AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
  AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
  AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=expected.body_sha`).Scan(&s.rejectionBatchCapable)
}

func (s *bindingSequenceCapture) captureRejectionBatch(ctx context.Context) error {
	if !s.rejectionBatchCapable {
		return nil
	}
	for _, coordinate := range s.coordinates {
		if hasBindingAudit(coordinate.Commands) {
			budget := s.parents.source.budget
			var rows, reads int
			if err := s.parents.tx.QueryRow(ctx, `SELECT available,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_capture_rejections_v1($1,$2,$3)`, string(s.binding),
				budget.RemainingRows(), budget.RemainingReads()).Scan(&s.rejectionBatchPrepared, &rows, &reads); err != nil {
				return err
			}
			return chargeNativePolicyBudget(budget, rows, reads)
		}
	}
	return nil
}

func hasBindingAudit(commands []reconcile.BindingCommand) bool {
	for _, command := range commands {
		if command.Kind == "audit" {
			return true
		}
	}
	return false
}

func (s *bindingSequenceCapture) applyRejectionBatch(ctx context.Context, tx pgx.Tx) (map[int64]bool, error) {
	if !s.rejectionBatchPrepared {
		return nil, nil
	}
	if s.parents.source.conn != tx.Conn() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	budget := s.parents.source.budget
	var numbers []int32
	var rows, reads int
	if err := tx.QueryRow(ctx, `SELECT handled,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_apply_rejections_v1($1,$2,$3)`, string(s.binding),
		budget.RemainingRows(), budget.RemainingReads()).Scan(&numbers, &rows, &reads); err != nil {
		return nil, err
	}
	if err := chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return nil, err
	}
	handled := make(map[int64]bool, len(numbers))
	var previous int32
	for _, number := range numbers {
		if number <= previous {
			return nil, kaname.ErrSourceUnconfirmed
		}
		handled[int64(number)] = true
		previous = number
	}
	return handled, nil
}
