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
			var available bool
			if err := s.parents.tx.QueryRow(ctx, `SELECT available,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_capture_rejections_v1($1,$2,$3)`, string(s.binding),
				budget.RemainingRows(), budget.RemainingReads()).Scan(&available, &rows, &reads); err != nil {
				return err
			}
			if available {
				if rows <= 0 {
					return kaname.ErrSourceUnconfirmed
				}
				s.rejectionBatchRows = rows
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
	if s.rejectionBatchRows == 0 {
		return nil, nil
	}
	if s.parents.source.conn != tx.Conn() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	budget := s.parents.source.budget
	var numbers []int32
	var rows, reads int
	installed, err := s.useRejectionLockset(ctx, tx)
	if err != nil {
		return nil, err
	}
	query := `SELECT handled,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_apply_rejections_v1($1,$2,$3)`
	if installed {
		query = `SELECT handled,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_apply_rejections_v2($1,$2,$3)`
	}
	if err := tx.QueryRow(ctx, query, string(s.binding),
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

// Capture and apply charge one row for every rejected member and its audit.
// Keep v1's eight-read boundary when a probe plus v2's sixteen reads would
// exhaust the original budget. No partial batch has run at this point.
func rejectionLocksetFits(batchRows, remainingRows, remainingReads int) bool {
	return batchRows > 0 && remainingRows > batchRows && remainingReads >= 1+16
}

func (s *bindingSequenceCapture) useRejectionLockset(ctx context.Context, tx pgx.Tx) (bool, error) {
	budget := s.parents.source.budget
	if !rejectionLocksetFits(s.rejectionBatchRows, budget.RemainingRows(), budget.RemainingReads()) {
		return false, nil
	}
	// The RC participant is admitted now. A migration between the RR read
	// and admission may have installed or removed the statement inventory.
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return false, err
	}
	var installed, valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=1,count(*) FILTER (
    WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
      AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=
          '6292972c6221ae18dd274911511b15b7f39f866306dfad662b050b02281b97c5')=1
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE p.oid=pg_catalog.to_regprocedure('kaname.authority_binding_stage_apply_rejections_v2(text,integer,integer)')`).
		Scan(&installed, &valid); err != nil {
		return false, err
	}

	if installed && !valid {
		return false, kaname.ErrSourceUnconfirmed
	}
	return installed, nil
}
