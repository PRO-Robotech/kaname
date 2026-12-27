// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	bindingProjectDeltaCapture    = "kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer)"
	bindingScopedDeltaCapture     = "kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)"
	bindingProjectDeltaRebase     = "kaname.authority_binding_stage_rebase_delta_v1(text,jsonb,bigint,uuid,integer,integer)"
	bindingAccountDeltaRebase     = "kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer)"
	bindingPublicationDeltaMark   = "kaname.authority_binding_stage_mark_publication_v1(text,jsonb,integer,integer)"
	bindingPublicationDeltaRebase = "kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer)"
	bindingVerificationRebase     = "kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)"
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
		legacyCapture = bindingProjectDeltaCapture
		legacyCaptureBody = "596520e40670de4f300b1ed64a074606ae5813384a846f984e779083424f8643"
		rebase = bindingProjectDeltaRebase
		rebaseBody = "3a35436b6f3e6b5525786d1e31f96be3b622963944d8a3b5716197e061492917"
		needsFollowOn = true
	case domain.ScopeAccount:
		rebase = bindingAccountDeltaRebase
		rebaseBody = "48058dcef2ccb0dc301a003107188ce75b1ac092e7b93475d1cdf4b9a031d8d1"
	default:
		return nil
	}
	catalogRows := 5
	if needsFollowOn {
		catalogRows++ // The project also checks its legacy capture entry.
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, catalogRows, 1); err != nil {
		return err
	}
	const scopedCaptureBody = "7b5ae9329e901cbb22a8333e3ca0f6ef20010c1224b4275f7c80aede87626d16"
	const publicationMarkBody = "ecbd890ecf412d554d670bb2aa2e583b9659098cbbf383001927f984385b7677"
	const publicationRebaseBody = "8b83269d743b02b473b5e7df4aefe54d1fdbb35bd684f5948ee0c97636ce4daf"
	const verificationBody = "e2f6166a8538da0fd7eb61dc7fe2c09a8e3b99428c3f53a18dd1083097ce43e2"
	var legacy, scoped, rebaseReady, publication, installed, verified bool
	if err := s.parents.tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE signature=$1)=1,
      count(*) FILTER (WHERE signature=$5)=1, count(*) FILTER (WHERE signature=$3)=1 AND (NOT $7::boolean
      OR pg_catalog.to_regprocedure('kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)') IS NOT NULL),
      count(*) FILTER (WHERE signature IN ($8,$10))=2,
      pg_catalog.to_regprocedure($12) IS NOT NULL, count(*) FILTER (WHERE signature=$12)=1
    FROM (VALUES (nullif($1::text,''),$2::text),($3::text,$4::text),($5::text,$6::text),
       ($8::text,$9::text),($10::text,$11::text),($12::text,$13::text)) expected(signature,body_sha)
    JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(expected.signature)
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
      AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=expected.body_sha`,
		legacyCapture, legacyCaptureBody, rebase, rebaseBody, bindingScopedDeltaCapture, scopedCaptureBody, needsFollowOn,
		bindingPublicationDeltaMark, publicationMarkBody, bindingPublicationDeltaRebase, publicationRebaseBody,
		bindingVerificationRebase, verificationBody).
		Scan(&legacy, &scoped, &rebaseReady, &publication, &installed, &verified); err != nil {
		return err
	}
	// An older schema may lack v2. An installed but unusable verifier
	// (including its required capture and v1 compatibility routines) is a
	// contract error, never evidence that the migration was rolled back.
	if installed && !(verified && scoped && rebaseReady && publication) {
		return kaname.ErrSourceUnconfirmed
	}
	s.verificationDeltaReady = verified
	s.registrationDeltaCapable = legacy && rebaseReady
	s.registrationDeltaScoped = scoped && rebaseReady
	s.registrationDeltaAccount = s.registrationDeltaScoped && scope == domain.ScopeAccount
	s.registrationDeltaPublication = s.registrationDeltaScoped && publication
	return nil
}

// Discard an expired attempt or replaced epoch generation before competing
// for writer admission. This observation cannot advance either cursor. The
// signed rebase still proves every change since the RR census.
func (s *bindingSequenceCapture) checkLocalAttempt(ctx context.Context, accounts []string, expected map[string]json.RawMessage) error {
	if s == nil || accounts == nil || !s.verificationDeltaReady || !s.registrationDeltaReady || !s.registrationDeltaAccount {
		return nil
	}
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued || claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return seed.ErrBindingClaimLost
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, len(accounts)+2, 2); err != nil {
		return err
	}
	var observed map[string]json.RawMessage
	var owned bool
	if err := s.parents.source.conn.QueryRow(ctx, `SELECT kaname.authority_binding_epoch_read($1::text[]) AS observed_before_admission,
        EXISTS (SELECT FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$2 AND lease_generation=$3
          AND lease_token=$4::uuid AND lease_until>clock_timestamp() AND completed<$3
          AND requested>=$3 AND applied_generation IS DISTINCT FROM $3)`,
		accounts, string(s.binding), claim.Generation, claim.Token).Scan(&observed, &owned); err != nil {
		return err
	}
	if !owned {
		return seed.ErrBindingClaimLost
	}
	if len(observed["$generation"]) == 0 || !bytes.Equal(observed["$generation"], expected["$generation"]) {
		return &bindingSnapshotConflict{accounts: accounts}
	}
	return nil
}

func verificationLeaseLost(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.ConstraintName == "kaname_binding_verification_lease_v1"
}

func (s *bindingSequenceCapture) rebaseRegistrationDelta(ctx context.Context, tx pgx.Tx, epochs []byte, timing *bindingTimer) ([]byte, error) {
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
	var verifier string
	var rows, reads int
	var err error
	switch {
	case s.verificationDeltaReady:
		verifier = "v2"
		err = s.queryOptionalBindingDelta(ctx, tx, bindingVerificationRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v2($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.registrationDeltaPublication:
		err = s.queryOptionalBindingDelta(ctx, tx, bindingPublicationDeltaRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v1($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.registrationDeltaAccount:
		err = s.queryOptionalBindingDelta(ctx, tx, bindingAccountDeltaRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_account_delta_v1($1,$2::text[],$3::jsonb,$4,$5)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	default:
		err = s.queryOptionalBindingDelta(ctx, tx, bindingProjectDeltaRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_delta_v1($1,$2::jsonb,$3,$4::uuid,$5,$6)`,
				string(s.binding), epochs, claim.Generation, claim.Token, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	}
	if err != nil {
		if preparedCleanupFailed(err) {
			return nil, err
		}
		if verificationLeaseLost(err) {
			return nil, errors.Join(seed.ErrBindingClaimLost, err)
		}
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
	if timing != nil && !s.registrationDeltaAccount && s.registrationDeltaAccounts == nil && timing.sample.Path == "global" {
		timing.sample.ProjectVerifier = verifier
	}
	return refreshed, nil
}

func (s *bindingSequenceCapture) markPublicationSnapshot(ctx context.Context, epochs []byte) error {
	if !s.registrationDeltaReady || !s.registrationDeltaPublication {
		return nil
	}
	budget := s.parents.source.budget
	var rows, reads int
	if err := s.queryOptionalBindingDelta(ctx, s.parents.tx, bindingPublicationDeltaMark, func(run pgx.Tx) error {
		return run.QueryRow(ctx, `SELECT logical_rows,logical_reads
    FROM kaname.authority_binding_stage_mark_publication_v1($1,$2::jsonb,$3,$4)`,
			string(s.binding), epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	}); err != nil {
		return err
	}
	return chargeNativePolicyBudget(budget, rows, reads)
}

// An optional migration can be rolled back after verification on this
// backend. The savepoint allows checking the server's own catalog after a
// top-level undefined-function error without trying to reuse a failed query.
func (s *bindingSequenceCapture) queryOptionalBindingDelta(ctx context.Context, tx pgx.Tx, signature string, query func(pgx.Tx) error) error {
	attempt, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	err = query(attempt)
	if err == nil {
		return attempt.Commit(ctx)
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	rollbackErr := attempt.Rollback(cleanup)
	cancel()
	if rollbackErr != nil {
		// This is the only rollback of the savepoint. ErrTxClosed also
		// leaves the rollback unconfirmed, so do not consult the catalog.
		return &preparedCleanupFailure{cause: err, cleanup: rollbackErr}
	}
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "42883" || postgres.Position == 0 || postgres.Where != "" || postgres.InternalQuery != "" {
		return err
	}
	if budgetErr := chargeNativePolicyBudget(s.parents.source.budget, 1, 1); budgetErr != nil {
		return errors.Join(err, budgetErr)
	}
	var missing bool
	if checkErr := tx.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure($1) IS NULL`, signature).Scan(&missing); checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if missing {
		return errors.Join(&bindingSnapshotConflict{accounts: s.registrationDeltaAccounts}, err)
	}
	return err
}
