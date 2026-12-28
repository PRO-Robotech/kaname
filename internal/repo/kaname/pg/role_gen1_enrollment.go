// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnrollRoleGen1 устанавливает команды Role для действующей пары Gen1 с BindingMetadata.
func (r *Repository) EnrollRoleGen1(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	if r == nil || r.master == nil || executor == nil || executor.master == nil || r.master == executor.master ||
		executor.slave != nil || r.fullContract != nil || executor.fullContract != nil || !sameAuthorityEndpoint(r, executor) ||
		target.Full || target.Revision != 0 || target.Digest != "" || target.Bundle.Validate() != nil ||
		target.RuntimeRole == "" || target.ExecutorRole == "" || target.RuntimeRole == target.ExecutorRole {
		return kaname.ErrSemanticIdentityUnavailable
	}
	if executor.master.Config().ConnConfig.User != target.ExecutorRole {
		return errors.New("Role executor connection does not match the configured LOGIN")
	}
	owner, err := r.master.Acquire(ctx)
	if err != nil {
		return errors.New("open migration owner connection for Role enrollment")
	}
	defer owner.Release()
	seat, err := executor.master.Acquire(ctx)
	if err != nil {
		return errors.New("open Role executor connection")
	}
	defer seat.Release()

	var pair credentialWriterPair
	err = initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, `SELECT current_user=session_user AND session_user::text=$1`,
			r.master.Config().ConnConfig.User); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		var err error
		pair, err = target.readPair(ctx, tx)
		if err != nil {
			return err
		}
		if !pair.bound {
			return errors.New("Role enrollment requires an existing configured runtime/executor LOGIN pair")
		}
		if err := verifyCredentialEnrollmentEndpoint(ctx, tx, seat, pair.executor, target.ExecutorRole); err != nil {
			return err
		}
		return installRoleGen1(ctx, tx, pair, target)
	})
	if err != nil {
		return fmt.Errorf("install Gen1 Role: %w", err)
	}
	if err := verifyCommittedRoleGen1(ctx, seat, pair, target); err != nil {
		return fmt.Errorf("verify committed Gen1 Role enrollment: %w", err)
	}
	return nil
}

func installRoleGen1(ctx context.Context, tx pgx.Tx, pair credentialWriterPair, target WriterEnrollment) error {
	id := target.Bundle.Identity()
	// Сначала сверяем активный Gen1 handoff и фактически доставленный каталог под drain.
	if err := requireCredentialWriterProof(ctx, tx, roleGen1OwnerProfileSQL,
		id.ModelID, id.CatalogID, id.ProjectorVersion, target.Bundle.ModelSource(), target.Bundle.CanonicalCatalog()); err != nil {
		return err
	}
	if err := authorityEditionsMatch(ctx, tx, target.Editions); err != nil {
		return err
	}
	if err := authorityCatalogMatches(ctx, tx, target.Bundle); err != nil {
		return err
	}
	if err := requireCredentialWriterProof(ctx, tx, roleGen1OwnerBindingContractSQL, pair.executor); err != nil {
		return fmt.Errorf("Role requires installed Gen1 BindingMetadata for the configured executor: %w", err)
	}
	if err := requireCredentialWriterProof(ctx, tx, roleGen1InstallationContractSQL); err != nil {
		return err
	}
	if err := requireCredentialWriterProof(ctx, tx, roleGen1OwnerInstallerSQL); err != nil {
		return err
	}

	var installed bool
	const marker = `SELECT kaname.authority_role_gen1_installation_required_v1()`
	if err := tx.QueryRow(ctx, marker).Scan(&installed); err != nil {
		return err
	}
	var allowedExecutor *uint32
	if installed {
		allowedExecutor = &pair.executor
	}
	if err := requireCredentialWriterProof(ctx, tx, roleGen1OwnerFacadeSQL, allowedExecutor, false); err != nil {
		return err
	}
	if installed {
		var ready bool
		if err := tx.QueryRow(ctx, roleGen1OwnerFacadeSQL, pair.executor, true).Scan(&ready); err != nil || ready {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `SELECT kaname.authority_role_gen1_install_v1()`); err != nil {
		return err
	}
	if err := requireCredentialWriterProof(ctx, tx, marker); err != nil {
		return err
	}
	return requireCredentialWriterProof(ctx, tx, roleGen1OwnerFacadeSQL, pair.executor, true)
}

func verifyCommittedRoleGen1(ctx context.Context, seat *pgxpool.Conn, pair credentialWriterPair, target WriterEnrollment) error {
	return pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
			return err
		}
		id := target.Bundle.Identity()
		if err := requireCredentialWriterProof(ctx, tx, enrolledBindingMetadataContractSQL,
			pair.runtime, target.RuntimeRole, id.ModelID, id.CatalogID, id.ProjectorVersion); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, roleGen1InstallationContractSQL); err != nil {
			return err
		}
		if err := requireCredentialWriterProof(ctx, tx, roleGen1EnrollmentSQL, pair.runtime, target.RuntimeRole); err != nil {
			return err
		}
		return authorityCatalogMatches(ctx, tx, target.Bundle)
	})
}

const roleGen1OwnerProfileSQL = `SELECT NOT pg_catalog.pg_is_in_recovery()
 AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
   WHERE c.singleton AND c.required_contract=1 AND c.staged_contract=1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.publication_model_revision)
 AND EXISTS(SELECT FROM kaname.authority_protocol_read_bundle() b
   WHERE (b.model_id,b.catalog_id,b.projector_version,b.model_source,b.catalog_json)=($1,$2,$3,$4,$5))`

const roleGen1OwnerFacadeSQL = roleGen1OwnerSQL + `, executor(oid,require_grant) AS (VALUES ($1::oid,$2::boolean))` + roleGen1FacadeCatalogSQL + `
 AND NOT EXISTS(SELECT FROM authority_owner o JOIN pg_catalog.pg_proc p ON p.pronamespace=o.namespace
   WHERE starts_with(p.proname::text,'_authority_role_gen1_') AND NOT EXISTS(SELECT FROM verified v WHERE v.oid=p.oid)
     AND (p.proowner<>o.owner OR EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner)))`

const roleGen1OwnerBindingContractSQL = `WITH executor(oid) AS (VALUES ($1::oid))` + enrolledBindingMetadataCatalogSQL + `
 AND has_table_privilege($1::oid,'kaname.roles','INSERT')
 AND has_table_privilege($1::oid,'kaname.roles','UPDATE')
 AND has_function_privilege($1::oid,'kaname.authority_role_actor_pair_ready_v1(oid,text)','EXECUTE')
 AND has_function_privilege($1::oid,'kaname.authority_role_actor_publication_matches_v1(bigint,text,text)','EXECUTE')`

const roleGen1OwnerInstallerSQL = roleGen1OwnerSQL + `
SELECT EXISTS(SELECT FROM authority_owner o JOIN pg_catalog.pg_proc p ON p.pronamespace=o.namespace AND p.proowner=o.owner
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
 WHERE p.oid=pg_catalog.to_regprocedure('kaname.authority_role_gen1_install_v1()')
   AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
   AND p.prorettype='void'::regtype AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL AND p.protrftypes IS NULL
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='d926be9ceffc7d4353749a3b97b36d40a9a4149758009b8570edd7177a15e440'
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname AND other.oid<>p.oid)
   AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))`
