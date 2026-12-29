// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"strings"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	bindingTargetProjectCapture     = "kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer)"
	bindingTargetProjectProof       = "kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer)"
	bindingTargetProjectCaptureBody = "b8ef6ba9d79ca504774bd85b23776db7c749c166639526d3bad734d4c96d4efb"
	bindingTargetProjectProofBody   = "4e0944994bf4fbfbfbcc7d7cb3473201d5ea5d22bddbe3fbaf2807e16ea5651b"
)

// Compare the complete versioned pair and the predecessor in one statement.
// A missing pair on a database still reporting 213 is an invalid installation.
// The runtime can read just version_id and is_applied in the migration ledger.
const bindingTargetProjectCatalog = `WITH point AS (
 SELECT CASE WHEN count(*)=0 THEN 'absent'
             WHEN count(*)=2 AND bool_and(valid IS TRUE) THEN 'valid'
             ELSE 'invalid' END AS state
 FROM (
   SELECT p.oid=pg_catalog.to_regprocedure(w.signature)
      AND p.proowner=n.nspowner AND p.prokind='f'
      AND p.prolang=(SELECT l.oid FROM pg_catalog.pg_language l WHERE l.lanname='plpgsql')
      AND p.prosecdef=w.entry AND p.proparallel='u' AND NOT (p.proisstrict OR p.proleakproof)
      AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=w.body_sha
      AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                      WHERE a.grantee<>p.proowner AND
                         (NOT w.entry OR a.grantee<>0 OR a.grantor<>p.proowner
                          OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
      AND CASE WHEN w.entry THEN
        p.provolatile='v' AND p.proretset AND p.prorettype='record'::regtype
        AND p.proargnames=ARRAY['p_input','p_accounts','p_epochs','p_rows','p_reads','logical_rows','logical_reads']
        AND p.proargmodes=ARRAY['i','i','i','i','i','t','t']::"char"[]
        AND p.proallargtypes=ARRAY['jsonb'::regtype,'text[]'::regtype,'jsonb'::regtype,'integer'::regtype,
                                  'integer'::regtype,'integer'::regtype,'integer'::regtype]::oid[]
        AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
        AND EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                    WHERE a.grantee=0 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
      ELSE
        p.provolatile='i' AND NOT p.proretset AND p.prorettype='jsonb'::regtype
        AND p.proargnames=ARRAY['p_index','p_binding','p_role_projection','p_rows']
        AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
        AND pg_catalog.has_function_privilege(p.proowner,p.oid,'EXECUTE')
      END AS valid
   FROM (VALUES
     ('authority_binding_stage_capture_target_project_v1',$1::text,$2::text,true),
     ('_authority_binding_stage_target_project_coordinates_v1',$3::text,$4::text,false)
   ) w(name,signature,body_sha,entry)
   JOIN pg_catalog.pg_proc p ON p.proname=w.name
   JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspname='kaname'
 ) functions
), applied AS (
 SELECT count(*) FILTER (WHERE version_id=20261228044338) AS projection,
        count(*) FILTER (WHERE version_id=20261229001342) AS target
 FROM ONLY goose_db_version
 WHERE is_applied AND version_id IN (20261228044338,20261229001342)
)
SELECT point.state,` + bindingProjectionSet + `,applied.projection,applied.target,
       pg_catalog.to_regclass('goose_db_version')=coalesce(pg_catalog.to_regclass('kaname.goose_db_version'),
                                                          pg_catalog.to_regclass('public.goose_db_version'))
FROM point,applied,(VALUES($5::text,$6::text,$7::text,$8::text,$9::text,$10::text))
  v5(capture,capture_body,rebase,rebase_body,proof,proof_body)`

type targetProjectReader interface {
	Conn() *pgx.Conn
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *bindingSequenceCapture) targetProjectInstalled(ctx context.Context, tx targetProjectReader) (bool, error) {
	if tx.Conn() != s.parents.source.conn {
		return false, kaname.ErrSourceUnconfirmed
	}
	// Two migration markers, three v5 functions, and the two point routines.
	// Charge all candidate slots on older schemas too.
	if err := chargeNativePolicyBudget(s.parents.source.budget, 7, 1); err != nil {
		return false, err
	}
	var pair, previous string
	var v5, point int
	var ledger bool
	err := tx.QueryRow(ctx, bindingTargetProjectCatalog,
		bindingTargetProjectCapture, bindingTargetProjectCaptureBody, bindingTargetProjectProof, bindingTargetProjectProofBody,
		bindingProjectionCapture, bindingProjectionCaptureBody, bindingProjectionRebase, bindingProjectionRebaseBody,
		bindingProjectionProof, bindingProjectionProofBody).Scan(&pair, &previous, &v5, &point, &ledger)
	if err != nil {
		return false, err
	}
	if ledger && previous == "valid" && v5 == 1 {
		if pair == "valid" && point == 1 {
			return true, nil
		}
		if pair == "absent" && point == 0 {
			return false, nil
		}
	}
	if ledger && previous == "absent" && pair == "absent" && v5 == 0 && point == 0 && s.targetProject == nil && !s.targetCatalogInstalled {
		// A fresh attempt before either optional extension uses the full census.
		return false, nil
	}
	return false, kaname.ErrSourceUnconfirmed
}

// The writer holds the migration barrier through application and ACK. A real
// rollback to 212 invalidates the proposal and restarts from a new RR snapshot.
func (s *bindingSequenceCapture) confirmTargetProject(ctx context.Context, tx pgx.Tx, accounts []string) error {
	if s == nil || (s.targetProject == nil && !s.targetCatalogChecked) {
		return nil
	}
	if s.targetProject != nil && (accounts != nil || s.registrationDeltaReady || s.projectionDeltaReady) {
		return kaname.ErrSourceUnconfirmed
	}
	installed, err := s.targetProjectInstalled(ctx, tx)
	if err != nil {
		return err
	}
	if !installed && (s.targetProject != nil || s.targetCatalogInstalled) {
		return &bindingSnapshotConflict{}
	}
	return nil
}

// Called only after the whole RR transaction rolled back successfully.
// The cached public routine can still be entered while the planner can
// no longer resolve its helper. A fresh, complete 212 catalog is required
// in either case. Never infer a rollback just from SQLSTATE 42883.
func (s *bindingSequenceCapture) targetProjectFailure(ctx context.Context, conn targetProjectReader, err error) error {
	var missing *pgconn.PgError
	if ctx.Err() != nil || s.projectCensus != "target_v1" || preparedCleanupFailed(err) ||
		!errors.As(err, &missing) || missing.Code != "42883" || missing.Routine != "ParseFuncOrColumn" {
		return err
	}
	entry := missing.Position > 0 && missing.InternalQuery == "" && missing.Where == "" &&
		strings.Contains(missing.Message, "kaname.authority_binding_stage_capture_target_project_v1(")
	helper := missing.InternalPosition > 0 &&
		strings.Contains(missing.Message, "kaname._authority_binding_stage_target_project_coordinates_v1(") &&
		strings.Contains(missing.Where, "authority_binding_stage_capture_target_project_v1(") &&
		strings.Contains(missing.InternalQuery, "kaname._authority_binding_stage_target_project_coordinates_v1(source_index,binding,role_projection,p_rows-used_rows)")
	if !entry && !helper {
		return err
	}
	installed, checkErr := s.targetProjectInstalled(ctx, conn)
	if checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if installed {
		return err
	}
	return errors.Join(&bindingSnapshotConflict{}, err)
}
