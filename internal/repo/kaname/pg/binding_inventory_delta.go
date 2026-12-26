// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *bindingSequenceCapture) findRegistrationDeltaCapability(ctx context.Context) error {
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued {
		return nil
	}
	if claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return seed.ErrBindingClaimLost
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, 1, 1); err != nil {
		return err
	}
	return s.parents.tx.QueryRow(ctx, `SELECT count(*)=2
    AND pg_catalog.to_regprocedure('kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)') IS NOT NULL
    FROM (VALUES
      ('kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer)', '596520e40670de4f300b1ed64a074606ae5813384a846f984e779083424f8643'),
      ('kaname.authority_binding_stage_rebase_delta_v1(text,jsonb,bigint,uuid,integer,integer)', '3a35436b6f3e6b5525786d1e31f96be3b622963944d8a3b5716197e061492917')
    ) expected(signature,body_sha)
    JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(expected.signature)
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
      AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=expected.body_sha`).Scan(&s.registrationDeltaCapable)
}

func (s *bindingSequenceCapture) rebaseRegistrationDelta(ctx context.Context, tx pgx.Tx, epochs []byte) ([]byte, error) {
	if s == nil || !s.registrationDeltaReady {
		return epochs, nil
	}
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued || claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return nil, seed.ErrBindingClaimLost
	}
	if s.parents.source.conn != tx.Conn() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	budget := s.parents.source.budget
	var refreshed []byte
	var rows, reads int
	err := tx.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_delta_v1($1,$2::jsonb,$3,$4::uuid,$5,$6)`,
		string(s.binding), epochs, claim.Generation, claim.Token, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
	if err != nil {
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "40001" && postgres.Message == "binding stage changed" {
			return nil, errors.Join(&bindingSnapshotConflict{}, err)
		}
		return nil, err
	}
	if !json.Valid(refreshed) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err = chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return nil, err
	}
	return refreshed, nil
}
