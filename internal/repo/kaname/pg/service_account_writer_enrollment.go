// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnrollServiceAccountWriters installs ServiceAccount.Create and SAKey.Issue
// together for the existing pair. An empty fingerprint preserves an existing
// bootstrap pin for this runtime, or leaves bootstrap unavailable on first install.
func (r *Repository) EnrollServiceAccountWriters(ctx context.Context, executor *Repository, target WriterEnrollment, bootstrapPEMSHA256 string) error {
	return r.withWriterEnrollmentConnections(ctx, executor, target, func(owner, seat *pgxpool.Conn) error {
		var pair credentialWriterPair
		err := pgx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			var err error
			pair, err = target.readPair(ctx, tx)
			if err != nil {
				return err
			}
			if !pair.bound {
				return errors.New("service account writer enrollment requires an existing configured runtime/executor LOGIN pair")
			}
			if err := verifyCredentialEnrollmentEndpoint(ctx, tx, seat, pair.executor, target.ExecutorRole); err != nil {
				return err
			}
			return target.verifyExecutorPair(ctx, seat, pair)
		})
		if err != nil {
			return fmt.Errorf("service account writer enrollment preflight: %w", err)
		}
		err = pgx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			return target.installServiceAccountWriters(ctx, tx, pair, bootstrapPEMSHA256)
		})
		if err != nil {
			return fmt.Errorf("install service account writers: %w", err)
		}
		err = pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
				return err
			}
			if err := verifyServiceAccountCreationAdmission(ctx, tx, pair.runtime, target.RuntimeRole); err != nil {
				return fmt.Errorf("verify ServiceAccount.Create: %w", err)
			}
			if err := verifySAKeyIssueAdmission(ctx, tx, pair.runtime, target.RuntimeRole, target.Bundle, target.Revision, target.Digest); err != nil {
				return fmt.Errorf("verify SAKey.Issue: %w", err)
			}
			return authorityCatalogMatches(ctx, tx, target.Bundle)
		})
		if err != nil {
			return fmt.Errorf("verify committed service account writer enrollment: %w", err)
		}
		return nil
	})
}

func (target WriterEnrollment) installServiceAccountWriters(ctx context.Context, tx pgx.Tx, pair credentialWriterPair, bootstrapPEMSHA256 string) error {
	if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
		return err
	}
	if err := requireCredentialWriterProof(ctx, tx, serviceAccountWriterInstallersSQL); err != nil {
		return err
	}
	// Keep another owner drain from committing between reading the previous
	// pin and entering the SAKey installer. The drain permits AccessShare.
	if err := requireCredentialWriterProof(ctx, tx, `SELECT 'accounts'=ANY(kaname.authority_protocol_tables())`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE kaname.accounts IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return err
	}
	const readPin = `SELECT coalesce(nullif($1::text,''),(SELECT pem_sha256 FROM ONLY kaname.authority_sa_key_bootstrap_pin
		WHERE singleton AND runtime_oid=$2::oid))`
	var pin *string
	if err := tx.QueryRow(ctx, readPin, bootstrapPEMSHA256, pair.runtime).Scan(&pin); err != nil {
		return err
	}
	const installKey = `SELECT kaname.authority_sa_key_issue_install_v1($1::oid::regrole,$2::oid::regrole,$3::text)`
	if _, err := tx.Exec(ctx, installKey, pair.runtime, pair.executor, pin); err != nil {
		return fmt.Errorf("install SAKey.Issue: %w", err)
	}
	// The SAKey installer enters the drain, and ServiceAccount.Create requires
	// the same drain. A failure in either step rolls back both installers.
	const installCreate = `SELECT kaname.authority_sa_create_install_v1($1::oid::regrole,$2::oid::regrole)`
	if _, err := tx.Exec(ctx, installCreate, pair.runtime, pair.executor); err != nil {
		return fmt.Errorf("install ServiceAccount.Create: %w", err)
	}
	lockedPair, err := target.readPair(ctx, tx)
	if err != nil {
		return err
	}
	if lockedPair != pair {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return target.verifyServiceAccountWriterProfile(ctx, tx)
}

func (target WriterEnrollment) verifyServiceAccountWriterProfile(ctx context.Context, tx pgx.Tx) error {
	contract := 1
	if target.Full {
		contract = 2
	}
	id := target.Bundle.Identity()
	const query = `SELECT NOT pg_is_in_recovery()
		AND kaname._authority_sa_key_generation_v1($2,$3,$4,$5,$6) IS TRUE
		AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract
			WHERE singleton AND required_contract=$1::integer AND staged_contract=$1::integer)
		AND kaname._authority_full_contract_storage_v3() IS TRUE
		AND kaname.authority_access_label_storage_valid_v1() IS TRUE
		AND EXISTS(SELECT FROM kaname.authority_protocol_read_bundle() b
			WHERE (b.model_id,b.catalog_id,b.projector_version,b.model_source,b.catalog_json)=($2,$3,$4,$7,$8))`
	if err := requireCredentialWriterProof(ctx, tx, query, contract, id.ModelID, id.CatalogID, id.ProjectorVersion,
		target.Revision, target.Digest, target.Bundle.ModelSource(), target.Bundle.CanonicalCatalog()); err != nil {
		return err
	}
	if err := authorityEditionsMatch(ctx, tx, target.Editions); err != nil {
		return err
	}
	return authorityCatalogMatches(ctx, tx, target.Bundle)
}

const serviceAccountWriterInstallersSQL = `
WITH expected(signature,args,digest) AS (VALUES
	('authority_sa_create_install_v1(regrole,regrole)',ARRAY['p_runtime','p_executor'],
		'35c9397f372979b2a428bda0d6982a4638b3725df62596885e5aa8f6b24a7267'),
	('authority_sa_key_issue_install_v1(regrole,regrole,text)',ARRAY['p_runtime','p_executor','p_bootstrap_pem_sha256'],
		'd75bc96a016a05ca21ae2b1cf95cb9b6ef5b1773298a83011dc67ed977dc1c33'))
SELECT NOT EXISTS(SELECT FROM expected e WHERE NOT EXISTS(
	SELECT FROM pg_proc p
	JOIN pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
	JOIN pg_language l ON l.oid=p.prolang AND l.lanname='plpgsql'
	WHERE n.nspname='kaname' AND p.proowner=current_user::regrole
		AND p.oid=to_regprocedure('kaname.'||e.signature) AND p.prokind='f'
		AND p.prorettype='void'::regtype AND p.provolatile='v' AND p.proparallel='u'
		AND NOT(p.prosecdef OR p.proretset OR p.proisstrict OR p.proleakproof)
		AND p.proargnames=e.args AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
		AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
		AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
		AND NOT EXISTS(SELECT FROM pg_proc x WHERE x.pronamespace=n.oid AND x.proname=p.proname AND x.oid<>p.oid)
		AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)))`
