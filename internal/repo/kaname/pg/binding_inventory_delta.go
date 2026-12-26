// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *bindingSequenceCapture) findRegistrationDeltaCapability(ctx context.Context, scope domain.Scope) error {
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued {
		return nil
	}
	if claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return seed.ErrBindingClaimLost
	}
	var legacyCapture, legacyCaptureBody, rebase, rebaseBody string
	var needsFollowOn bool
	switch scope {
	case domain.ScopeProject:
		legacyCapture = "kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer)"
		legacyCaptureBody = "596520e40670de4f300b1ed64a074606ae5813384a846f984e779083424f8643"
		rebase = "kaname.authority_binding_stage_rebase_delta_v1(text,jsonb,bigint,uuid,integer,integer)"
		rebaseBody = "3a35436b6f3e6b5525786d1e31f96be3b622963944d8a3b5716197e061492917"
		needsFollowOn = true
	case domain.ScopeAccount:
		rebase = "kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer)"
		rebaseBody = "48058dcef2ccb0dc301a003107188ce75b1ac092e7b93475d1cdf4b9a031d8d1"
	default:
		return nil
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, 1, 1); err != nil {
		return err
	}
	const scopedCapture = "kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)"
	const scopedCaptureBody = "7b5ae9329e901cbb22a8333e3ca0f6ef20010c1224b4275f7c80aede87626d16"
	var legacy, scoped, rebaseReady bool
	if err := s.parents.tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE signature=$1)=1,
      count(*) FILTER (WHERE signature=$5)=1, count(*) FILTER (WHERE signature=$3)=1 AND (NOT $7::boolean
      OR pg_catalog.to_regprocedure('kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)') IS NOT NULL)
    FROM (VALUES (nullif($1::text,''),$2::text),($3::text,$4::text),($5::text,$6::text)) expected(signature,body_sha)
    JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(expected.signature)
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
      AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=expected.body_sha`,
		legacyCapture, legacyCaptureBody, rebase, rebaseBody, scopedCapture, scopedCaptureBody, needsFollowOn).
		Scan(&legacy, &scoped, &rebaseReady); err != nil {
		return err
	}
	s.registrationDeltaCapable = legacy && rebaseReady
	s.registrationDeltaScoped = scoped && rebaseReady
	s.registrationDeltaAccount = s.registrationDeltaScoped && scope == domain.ScopeAccount
	return nil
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
	var err error
	if s.registrationDeltaAccount {
		err = tx.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_account_delta_v1($1,$2::text[],$3::jsonb,$4,$5)`,
			string(s.binding), s.registrationDeltaAccounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
	} else {
		err = tx.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_delta_v1($1,$2::jsonb,$3,$4::uuid,$5,$6)`,
			string(s.binding), epochs, claim.Generation, claim.Token, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
	}
	if err != nil {
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "40001" && postgres.Message == "binding stage changed" {
			return nil, errors.Join(&bindingSnapshotConflict{accounts: s.registrationDeltaAccounts}, err)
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
