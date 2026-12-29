// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	bindingEmptyAccountVerifier  = "kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer)"
	bindingEmptyAccountFinalizer = "kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)"
)

func fitsEmptyAccountBudget(rows, reads int) bool {
	// The ABI discovery charges two rows and one read. The verifier needs
	// six rows/eight reads; finalization needs another eight rows/ten reads.
	return rows >= 16 && reads >= 19
}

// Admission drains schema changes. Discover the optional owner ABI inside
// the admitted transaction, with the same budget as capture and apply.
func (s *bindingSequenceCapture) canVerifyEmptyAccount(ctx context.Context, tx pgx.Tx) (bool, error) {
	budget := s.parents.source.budget
	// Leave the previous budget boundary available for the ordinary path.
	if !fitsEmptyAccountBudget(budget.RemainingRows(), budget.RemainingReads()) {
		return false, nil
	}
	if err := chargeNativePolicyBudget(budget, 2, 1); err != nil {
		return false, err
	}
	const verifyBody = "dde8c16252d47e1f2ef822256bdaaf8937c1b7a976ee38b900eaa5aa49bf74a9"
	const finalizeBody = "2d27dc79a3464258561f05843ec1cb988beca8a0139828b67afc864fdaaed11b"
	// pg_dump omits default-equivalent function ACLs. On restore, NULL
	// represents the PostgreSQL default while an explicit REVOKE still applies.
	var present, valid int
	var sequenceStorageAbsent bool
	err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (
        WHERE p.oid=pg_catalog.to_regprocedure(w.signature) AND p.proowner=n.nspowner
          AND p.prolang=(SELECT l.oid FROM pg_catalog.pg_language l WHERE l.lanname='plpgsql')
          AND p.prokind='f' AND p.prosecdef=w.definer AND p.provolatile='v' AND p.proparallel='u'
          AND NOT (p.proisstrict OR p.proleakproof)
          AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
          AND p.proargnames=ARRAY['p_binding','p_accounts','p_epochs','p_generation','p_token']
                || CASE WHEN w.definer THEN ARRAY['p_receipted'] ELSE ARRAY[]::text[] END
                || ARRAY['p_rows','p_reads','decision_at','logical_rows','logical_reads']
          AND p.proargmodes=pg_catalog.array_fill('i'::"char",ARRAY[p.pronargs::integer])
                || ARRAY['t','t','t']::"char"[]
          AND p.proallargtypes=ARRAY['text'::regtype,'text[]'::regtype,'jsonb'::regtype,'bigint'::regtype,'uuid'::regtype]::oid[]
                || CASE WHEN w.definer THEN ARRAY['boolean'::regtype]::oid[] ELSE ARRAY[]::oid[] END
                || ARRAY['integer'::regtype,'integer'::regtype,'timestamptz'::regtype,'integer'::regtype,'integer'::regtype]::oid[]
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
          AND EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                     WHERE a.grantee=0 AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
          AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                         WHERE a.grantee NOT IN (0,p.proowner))
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=w.body),
          pg_catalog.to_regclass('pg_temp.kaname_sequence_expectation') IS NULL
          AND pg_catalog.to_regclass('pg_temp.kaname_authority_sequence_program') IS NULL
          AND pg_catalog.to_regclass('pg_temp.kaname_authority_sequence_effects') IS NULL
      FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
      JOIN (VALUES
          ('authority_binding_verify_empty_account_v1',$1::text,$2::text,true),
          ('authority_binding_finalize_empty_account_v1',$3::text,$4::text,false)
      ) w(name,signature,body,definer) ON p.proname=w.name
      WHERE n.nspname='kaname'`,
		bindingEmptyAccountVerifier, verifyBody, bindingEmptyAccountFinalizer, finalizeBody).
		Scan(&present, &valid, &sequenceStorageAbsent)
	if err != nil {
		return false, err
	}
	if present == 0 {
		return false, nil
	}
	if present != 2 || valid != 2 {
		return false, kaname.ErrSourceUnconfirmed
	}
	// Prepared writes can leave private ON COMMIT DELETE ROWS tables on a
	// pooled backend. The ordinary owner program checks and reuses that storage.
	return sequenceStorageAbsent, nil
}

func (s *bindingSequenceCapture) verifyEmptyAccount(ctx context.Context, tx pgx.Tx, accounts []string, epochs []byte, finalize bool) (time.Time, error) {
	if s.parents.source.conn != tx.Conn() {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	claim, ok := seed.BindingClaimFromContext(ctx)
	if !ok || claim.ID != s.binding || claim.Generation <= 0 || claim.Token == "" {
		return time.Time{}, seed.ErrBindingClaimLost
	}
	budget := s.parents.source.budget
	var at time.Time
	var rows, reads int
	query := `SELECT decision_at,logical_rows,logical_reads
      FROM kaname.authority_binding_verify_empty_account_v1($1,$2::text[],$3::jsonb,$4,$5::uuid,false,$6,$7)`
	if finalize {
		// The queue row is the last business lock. Bound the whole
		// receipt statement by the same timeout as the ordinary path.
		receipt, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ctx = receipt
		query = `SELECT decision_at,logical_rows,logical_reads
      FROM kaname.authority_binding_finalize_empty_account_v1($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`
	}
	err := tx.QueryRow(ctx, query, string(s.binding), accounts, epochs, claim.Generation, claim.Token,
		budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &rows, &reads)
	if verificationLeaseLost(err) {
		return time.Time{}, errors.Join(seed.ErrBindingClaimLost, err)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.Message == "binding stage changed" {
		return time.Time{}, errors.Join(&bindingSnapshotConflict{accounts: accounts}, err)
	}
	if err != nil {
		return time.Time{}, err
	}
	return at, chargeNativePolicyBudget(budget, rows, reads)
}
