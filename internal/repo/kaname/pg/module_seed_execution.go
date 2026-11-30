// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// ModuleSeedExecutionResult describes one committed application of an owner
// approval. The approval ID stays stable when the same document is replayed.
type ModuleSeedExecutionResult struct {
	ApprovalID string
	Report     moduleseed.Report
}

// ModuleSeedExecutor holds the enrolled LOGIN and authority profile for the
// signed seed command. Its pools belong to startup.
type ModuleSeedExecutor struct {
	repo                *Repository
	target              ModuleSeedApprovalTarget
	runtimeOID, seatOID uint32
	runtimeName         string
	seatName            string
}

// NewEnrolledModuleSeedExecutor opens the installed Gen1 or FULL seed command
// on the separate executor LOGIN. Both FULL repositories must carry the same
// identity and publication coordinate on their respective primary pools.
func NewEnrolledModuleSeedExecutor(ctx context.Context, primary, executor *Repository, bundle *granteffect.Bundle,
	target ModuleSeedApprovalTarget,
) (*ModuleSeedExecutor, error) {
	if primary == nil || executor == nil || primary.master == nil || executor.master == nil ||
		primary.master == executor.master || executor.slave != nil || !sameAuthorityEndpoint(primary, executor) ||
		bundle.Validate() != nil || bundle.Identity() != target.Identity {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	switch target.WriterContract {
	case 1:
		if primary.fullContract != nil || executor.fullContract != nil || target.PublicationRevision != 0 || target.PublicationDigest != "" {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
	case 2:
		if !primary.fullContractMatches(bundle) || !executor.fullContractMatches(bundle) ||
			!primary.fullContract.profile.MatchesPublication(target.PublicationRevision, target.PublicationDigest) ||
			!executor.fullContract.profile.MatchesPublication(target.PublicationRevision, target.PublicationDigest) {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
	default:
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	e := &ModuleSeedExecutor{repo: executor, target: target,
		runtimeName: primary.master.Config().ConnConfig.User, seatName: executor.master.Config().ConnConfig.User}
	if e.runtimeName == "" || e.seatName == "" || e.runtimeName == e.seatName {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}

	ctx, cancel := context.WithTimeout(ctx, authorityLifecycleDeadline)
	defer cancel()
	if err := primary.ValidateAuthorityRuntime(ctx); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if err := executor.ValidateAuthorityRuntime(ctx); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	seat, err := executor.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer seat.Release()
	if err := pgx.BeginTxFunc(ctx, primary.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
			return err
		}
		const identities = `SELECT runtime.oid,seat.oid FROM pg_catalog.pg_roles runtime
CROSS JOIN pg_catalog.pg_roles seat WHERE current_user=session_user AND runtime.rolname=session_user
 AND runtime.rolname::text=$1 AND seat.rolname::text=$2 AND runtime.rolcanlogin AND seat.rolcanlogin
 AND runtime.oid<>seat.oid AND NOT pg_catalog.pg_is_in_recovery()`
		if err := tx.QueryRow(ctx, identities, e.runtimeName, e.seatName).Scan(&e.runtimeOID, &e.seatOID); err != nil {
			return err
		}
		return verifyCredentialEnrollmentEndpoint(ctx, tx, seat, e.seatOID, e.seatName)
	}); err != nil {
		return nil, fmt.Errorf("verify module seed LOGINs: %w", errors.Join(kaname.ErrSemanticIdentityUnavailable, err))
	}
	if err := pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return e.verifyAdmission(ctx, tx)
	}); err != nil {
		return nil, fmt.Errorf("verify module seed enrollment: %w", errors.Join(kaname.ErrSemanticIdentityUnavailable, err))
	}
	return e, nil
}

// Pin both owner closures before calling the readiness function. The
// publication and each exact approval are checked again by the SQL command.
const moduleSeedReadinessPrefix = `
WITH expected(signature,digest,volatility,result,argument_names) AS (VALUES
`

const moduleSeedExecutionReadinessSQL = moduleSeedReadinessPrefix + `
 ('kaname.authority_module_seed_execute_ready_v1(oid,text,integer,text,text,text,bigint,text)',
  '470859abddb1c9dccbec4a4aac2ac8382b1453414fe4764326a1781a3d6a8027','s','boolean',
  ARRAY['p_runtime','p_runtime_name','p_writer_contract','p_model','p_catalog','p_projector','p_publication_revision','p_publication_digest']),
 ('kaname.authority_module_seed_execute_v1(text,text,bigint,text,text,text,bytea,integer,text,text,text,bigint,text)',
  '69d64b79fb5417ea02f90a8a582cd3e5116892001221c9e714a523da3b25356e','v','jsonb',
  ARRAY['p_module','p_selection','p_document_revision','p_document_digest','p_raw_digest','p_effect_digest','p_action_wire',
        'p_writer_contract','p_model','p_catalog','p_projector','p_publication_revision','p_publication_digest'])
` + moduleSeedReadinessSuffix

const moduleSeedApprovalReadinessSQL = moduleSeedReadinessPrefix + `
 ('kaname.authority_module_seed_approval_ready_v1(oid,text,text,text,text,text,text,bigint,text,text,text,bytea)',
  '33f3d1f305fe182255948e9bd54f6269071c3e2e0b1e4af2e3f902ea97db5326','s','boolean',
  ARRAY['p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_module','p_selection',
        'p_document_revision','p_document_digest','p_raw_digest','p_effect_digest','p_action_wire'])
` + moduleSeedReadinessSuffix

const moduleSeedReadinessSuffix = `
)
SELECT current_user=session_user AND NOT EXISTS (
 SELECT FROM expected e WHERE NOT EXISTS (
  SELECT FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
  JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
  WHERE n.nspname='kaname' AND p.oid=to_regprocedure(e.signature) AND p.prokind='f'
   AND p.prosecdef AND p.provolatile::text=e.volatility AND p.prorettype=to_regtype(e.result)
   AND p.proparallel='u' AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.proargnames=e.argument_names AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
   AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest AND has_function_privilege(p.oid,'EXECUTE')
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc s WHERE s.pronamespace=n.oid AND s.proname=p.proname AND s.oid<>p.oid)
   AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE a.grantee<>p.proowner AND (a.grantee<>current_user::regrole OR a.grantor<>p.proowner
     OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
 )
)`

func (e *ModuleSeedExecutor) verifyAdmission(ctx context.Context, tx pgx.Tx) error {
	if err := requireCredentialWriterProof(ctx, tx, moduleSeedExecutionReadinessSQL); err != nil {
		return err
	}
	const ready = `SELECT current_user=session_user AND EXISTS (
 SELECT FROM pg_catalog.pg_roles seat WHERE seat.rolname=session_user AND seat.rolname::text=$9::text AND seat.oid=$10::oid)
 AND kaname.authority_module_seed_execute_ready_v1($1::oid,$2::text,$3::integer,$4::text,$5::text,$6::text,$7::bigint,$8::text) IS TRUE`
	t := e.target
	return requireCredentialWriterProof(ctx, tx, ready, e.runtimeOID, e.runtimeName, t.WriterContract,
		t.ModelID, t.CatalogID, t.ProjectorVersion, t.PublicationRevision, t.PublicationDigest, e.seatName, e.seatOID)
}

// ApprovalReady reads only the exact owner approval for an unpublished FULL
// seed. The executor still verifies its live sources and admission on Apply.
func (e *ModuleSeedExecutor) ApprovalReady(ctx context.Context, plan *moduleseed.SignedPlan,
	selection ModuleSeedSelection, documentRevision *int64,
) (bool, error) {
	if e == nil || e.repo == nil || e.target.WriterContract != 2 || e.target.PublicationRevision != 0 ||
		plan == nil || plan.Module() == "" ||
		(selection != ModuleSeedDelivered && (selection != ModuleSeedImageOwn || plan.Module() != "iam")) {
		return false, kaname.ErrInvalidAuthorityFencePlan
	}
	var ready bool
	err := pgx.BeginTxFunc(ctx, e.repo.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireCredentialWriterProof(ctx, tx, moduleSeedApprovalReadinessSQL); err != nil {
			return err
		}
		const query = `SELECT kaname.authority_module_seed_approval_ready_v1(
 $1::oid,$2::text,$3::text,$4::text,$5::text,$6::text,$7::text,$8::bigint,$9::text,$10::text,$11::text,$12::bytea)`
		t := e.target
		return tx.QueryRow(ctx, query, e.runtimeOID, e.runtimeName, t.ModelID, t.CatalogID, t.ProjectorVersion,
			plan.Module(), string(selection), documentRevision, plan.DocumentDigest(), plan.RawDigest(),
			plan.EffectDigest(), plan.ActionsJSON()).Scan(&ready)
	})
	return ready && err == nil, err
}

type moduleSeedExecutionReceipt struct {
	ApprovalID      pgtype.UUID `json:"approval_id"`
	WrittenAccounts *int        `json:"written_accounts"`
	WrittenGroups   *int        `json:"written_groups"`
	WrittenJoins    *int        `json:"written_joins"`
	WrittenGrants   *int        `json:"written_grants"`
}

// Apply submits the selected delivery's immutable plan and revision to the
// signed command. Its SQL entry resolves the exact owner approval and holds the
// authority and effect proofs through commit. The result belongs to the
// committed attempt.
func (e *ModuleSeedExecutor) Apply(ctx context.Context, plan *moduleseed.SignedPlan,
	selection ModuleSeedSelection, documentRevision *int64,
) (ModuleSeedExecutionResult, error) {
	var result ModuleSeedExecutionResult
	if e == nil || e.repo == nil || plan == nil || plan.Module() == "" ||
		(selection != ModuleSeedDelivered && (selection != ModuleSeedImageOwn || plan.Module() != "iam")) {
		return result, kaname.ErrInvalidAuthorityFencePlan
	}
	var revision *int64
	if documentRevision != nil {
		value := *documentRevision
		if value <= 0 {
			return result, kaname.ErrInvalidAuthorityFencePlan
		}
		revision = &value
	}
	t := e.target
	if pinned, ok := authzsnapshot.FromContext(ctx); ok && (pinned == nil || t.PublicationRevision <= 0 ||
		pinned.Revision != t.PublicationRevision || pinned.Digest != t.PublicationDigest || pinned.CatalogID != t.CatalogID) {
		return result, errors.Join(kaname.ErrSemanticIdentityUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	ctx, cancel := context.WithTimeout(ctx, authorityLifecycleDeadline)
	defer cancel()
	actions := plan.ActionsJSON()
	err := executePreparedAttempts(ctx, func(ctx context.Context) (pgx.Tx, error) {
		return e.repo.master.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	}, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
			return err
		}
		if err := e.verifyAdmission(ctx, tx); err != nil {
			return err
		}
		const execute = `SELECT kaname.authority_module_seed_execute_v1(
 $1::text,$2::text,$3::bigint,$4::text,$5::text,$6::text,$7::bytea,$8::integer,$9::text,$10::text,$11::text,$12::bigint,$13::text)`
		var receipt moduleSeedExecutionReceipt
		if err := tx.QueryRow(ctx, execute, plan.Module(), string(selection), revision,
			plan.DocumentDigest(), plan.RawDigest(), plan.EffectDigest(), actions, t.WriterContract,
			t.ModelID, t.CatalogID, t.ProjectorVersion, t.PublicationRevision, t.PublicationDigest).Scan(&receipt); err != nil {
			return err
		}
		if e.repo.fullContract != nil {
			// SQL holds the authority entry through commit. Confirm the pinned
			// publication under that barrier in a fresh Read Committed statement.
			if err := e.repo.fullContract.profile.ConfirmPublication(ctx, tx); err != nil {
				return err
			}
		}
		report := plan.Report()
		if !receipt.ApprovalID.Valid || receipt.WrittenAccounts == nil || receipt.WrittenGroups == nil ||
			receipt.WrittenJoins == nil || receipt.WrittenGrants == nil ||
			*receipt.WrittenAccounts < 0 || *receipt.WrittenAccounts > report.DeclaredAccounts ||
			*receipt.WrittenGroups < 0 || *receipt.WrittenGroups > report.DeclaredGroups ||
			*receipt.WrittenJoins < 0 || *receipt.WrittenJoins > report.DeclaredJoins ||
			*receipt.WrittenGrants < 0 || (report.DeclaredGrants == 0 && *receipt.WrittenGrants != 0) {
			return kaname.ErrSourceUnconfirmed
		}
		report.WrittenAccounts = *receipt.WrittenAccounts
		report.WrittenGroups = *receipt.WrittenGroups
		report.WrittenJoins = *receipt.WrittenJoins
		report.WrittenGrants = *receipt.WrittenGrants
		result = ModuleSeedExecutionResult{ApprovalID: receipt.ApprovalID.String(), Report: report}
		return nil
	})
	if err != nil {
		var pgerr *pgconn.PgError
		if errors.As(err, &pgerr) && pgerr.Code == "P1036" {
			err = errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
		}
		return ModuleSeedExecutionResult{}, fmt.Errorf("execute seed for %s: %w", plan.Module(), err)
	}
	return result, nil
}
