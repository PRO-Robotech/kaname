// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const executorConnectionMismatch = "credential executor connection does not match the primary database and LOGIN"

// WriterEnrollment pins one already installed authority generation.
// Revision zero denotes either Gen1 or static FULL.
type WriterEnrollment struct {
	Bundle       *granteffect.Bundle
	Editions     []kaname.AuthorityModuleEdition
	Full         bool
	Revision     int64
	Digest       string
	RuntimeRole  string
	ExecutorRole string
}

type credentialWriterPair struct {
	runtime, executor uint32
	bound             bool
}

// EnrollCredentialWriters installs finite credential commands and their
// operation execution fence. The owner operations commit
// separately and can be repeated for the same pair and authority generation.
func (r *Repository) EnrollCredentialWriters(ctx context.Context, executor *Repository, target WriterEnrollment) error {
	return r.withWriterEnrollment(ctx, executor, target, func(owner, seat *pgxpool.Conn, pair credentialWriterPair) error {
		return target.installCredentialWriters(ctx, owner, seat, pair)
	})
}

func (r *Repository) withWriterEnrollment(ctx context.Context, executor *Repository, target WriterEnrollment,
	install func(owner, seat *pgxpool.Conn, pair credentialWriterPair) error,
) error {
	return r.withWriterEnrollmentConnections(ctx, executor, target, func(owner, seat *pgxpool.Conn) error {
		var pair credentialWriterPair
		if err := pgx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := lockMetadataAuthority(ctx, tx); err != nil {
				return err
			}
			var err error
			pair, err = target.readPair(ctx, tx)
			if err != nil {
				return err
			}
			if err := verifyCredentialEnrollmentEndpoint(ctx, tx, seat, pair.executor, target.ExecutorRole); err != nil {
				return err
			}
			return target.verifyOwnerProfile(ctx, tx)
		}); err != nil {
			return fmt.Errorf("credential enrollment preflight: %w", err)
		}
		if !pair.bound {
			if err := target.bootstrapPair(ctx, owner, pair); err != nil {
				return fmt.Errorf("configure credential writer pair: %w", err)
			}
		}
		if err := target.verifyExecutorPair(ctx, seat, pair); err != nil {
			return fmt.Errorf("confirm credential writer pair after pair configuration: %w", err)
		}
		return install(owner, seat, pair)
	})
}

func (r *Repository) withWriterEnrollmentConnections(ctx context.Context, executor *Repository, target WriterEnrollment,
	enroll func(owner, seat *pgxpool.Conn) error,
) error {
	if r == nil || r.master == nil || executor == nil || executor.master == nil || r.master == executor.master ||
		executor.slave != nil || !sameAuthorityEndpoint(r, executor) || target.Bundle.Validate() != nil ||
		target.RuntimeRole == "" || target.ExecutorRole == "" || target.RuntimeRole == target.ExecutorRole ||
		target.Revision < 0 || (target.Revision == 0) != (target.Digest == "") || (!target.Full && target.Revision != 0) {
		return kaname.ErrSemanticIdentityUnavailable
	}
	if executor.master.Config().ConnConfig.User != target.ExecutorRole {
		return errors.New(executorConnectionMismatch)
	}
	owner, err := r.master.Acquire(ctx)
	if err != nil {
		return errors.New("open migration owner connection for credential enrollment")
	}
	defer owner.Release()
	var straightOwnerLogin bool
	if err := owner.QueryRow(ctx, `SELECT current_user=session_user AND session_user::text=$1`,
		r.master.Config().ConnConfig.User).Scan(&straightOwnerLogin); err != nil || !straightOwnerLogin {
		return errors.New("migration owner connection does not match the configured LOGIN")
	}
	if _, err := owner.Exec(ctx, `SELECT kaname.authority_protocol_require_owner()`); err != nil {
		return err
	}
	seat, err := executor.master.Acquire(ctx)
	if err != nil {
		return errors.New("open credential executor connection")
	}
	defer seat.Release()
	return enroll(owner, seat)
}

func (target WriterEnrollment) installCredentialWriters(ctx context.Context, owner, seat *pgxpool.Conn, pair credentialWriterPair) error {
	id := target.Bundle.Identity()
	identityArgs := []any{pair.runtime, pair.executor, id.ModelID, id.CatalogID, id.ProjectorVersion, target.Revision, target.Digest}
	resetInstall := `SELECT kaname.authority_reset_second_factor_staged_install_v1($1::oid::regrole,$2::oid::regrole,true)`
	if target.Full {
		resetInstall = `SELECT kaname.authority_reset_second_factor_full_install_v1($1::oid::regrole,$2::oid::regrole,true)`
	}
	for _, step := range []struct {
		name, query string
		args        []any
	}{
		{"AccessKey registration", `SELECT kaname.authority_access_key_registration_install_v1($1::oid::regrole,$2::oid::regrole,$3,$4,$5,$6,$7)`, identityArgs},
		{"UserToken Issue", `SELECT kaname.authority_user_token_issue_install_v1($1::oid::regrole,$2::oid::regrole,$3,$4,$5,$6,$7)`, identityArgs},
		{"ResetSecondFactor", resetInstall, identityArgs[:2]},
		{"operation executor", `SELECT kaname.install_operation_executor_v1($1::oid::regrole,$2::oid::regrole)`, identityArgs[:2]},
	} {
		// Each installer acquires its own drain. Identity and pair checks
		// after the call run under that drain, before the step can commit.
		if err := initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, step.query, step.args...); err != nil {
				return err
			}
			return target.verifyLockedEnrollment(ctx, tx, pair)
		}); err != nil {
			return fmt.Errorf("install %s (preceding steps commit separately): %w", step.name, err)
		}
	}
	if err := target.verifyExecutorAdmission(ctx, seat, pair); err != nil {
		return fmt.Errorf("verify committed credential writer steps: %w", err)
	}
	return nil
}

func (target WriterEnrollment) readPair(ctx context.Context, tx pgx.Tx) (credentialWriterPair, error) {
	const query = `SELECT r.oid,s.oid,p.singleton IS TRUE,
	  p.singleton IS NULL OR (p.runtime_oid,p.runtime_name,p.role_oid,p.role_name)=(r.oid,r.rolname,s.oid,s.rolname)
	FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_roles s
	LEFT JOIN ONLY kaname.authority_role_actor_login p ON p.singleton
	WHERE r.rolname::text=$1 AND s.rolname::text=$2 AND r.oid<>s.oid
	  AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
	  AND kaname._authority_role_actor_ordinary_login_v1(s.oid)
	  AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=s.oid)`
	var pair credentialWriterPair
	var eligible bool
	if err := tx.QueryRow(ctx, query, target.RuntimeRole, target.ExecutorRole).Scan(&pair.runtime, &pair.executor, &pair.bound, &eligible); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pair, errors.New("credential enrollment requires distinct existing restricted LOGINs")
		}
		return pair, err
	}
	if !eligible {
		return pair, errors.New("credential enrollment requires the existing role pair")
	}
	return pair, nil
}

func (target WriterEnrollment) bootstrapPair(ctx context.Context, owner *pgxpool.Conn, expected credentialWriterPair) error {
	return initializationtx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Every configure drains accounts before reading or modifying the pair.
		// An AccessShare lock is permitted by the drain's freshness check and
		// keeps a competing configure from binding the pair after this read.
		if err := requireCredentialWriterProof(ctx, tx, `SELECT 'accounts'=ANY(kaname.authority_protocol_tables())`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `LOCK TABLE kaname.accounts IN ACCESS SHARE MODE NOWAIT`); err != nil {
			return err
		}
		pair, err := target.readPair(ctx, tx)
		if err != nil {
			return err
		}
		if pair.runtime != expected.runtime || pair.executor != expected.executor {
			return kaname.ErrSemanticIdentityUnavailable
		}
		if pair.bound {
			return nil
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::oid::regrole,$2::oid::regrole)`,
			pair.runtime, pair.executor); err != nil {
			return err
		}
		return target.verifyLockedEnrollment(ctx, tx, expected)
	})
}

func (target WriterEnrollment) verifyLockedEnrollment(ctx context.Context, tx pgx.Tx, expected credentialWriterPair) error {
	pair, err := target.readPair(ctx, tx)
	if err != nil {
		return err
	}
	if !pair.bound || pair.runtime != expected.runtime || pair.executor != expected.executor {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return target.verifyOwnerProfile(ctx, tx)
}

func (target WriterEnrollment) verifyOwnerProfile(ctx context.Context, tx pgx.Tx) error {
	id := target.Bundle.Identity()
	contract := 1
	if target.Full {
		contract = 2
	}
	const query = `SELECT NOT pg_catalog.pg_is_in_recovery() AND current_user=session_user
	  AND kaname._authority_access_key_registration_profile_v1($1::integer,$2,$3,$4,$5,$6) IS TRUE
	  AND ($1=1 OR kaname.authority_full_contract_validate_v3($2,$3,$4) IS TRUE)
	  AND EXISTS(SELECT FROM ONLY kaname.authority_bundle_handoff b WHERE b.singleton
	    AND b.model_source=$7 AND b.catalog_json=$8 AND kaname._authority_user_token_issue_model_v1(b.model_source))`
	if err := requireCredentialWriterProof(ctx, tx, query, contract, id.ModelID, id.CatalogID, id.ProjectorVersion,
		target.Revision, target.Digest, target.Bundle.ModelSource(), target.Bundle.CanonicalCatalog()); err != nil {
		return err
	}
	if err := authorityEditionsMatch(ctx, tx, target.Editions); err != nil {
		return err
	}
	return authorityCatalogMatches(ctx, tx, target.Bundle)
}

func verifyCredentialEnrollmentEndpoint(ctx context.Context, owner pgx.Tx, seat *pgxpool.Conn, executorOID uint32, executorName string) error {
	// A transaction lock on a random key is visible only on the same database.
	// It uses PostgreSQL's bigint key space, separate from the authority drain.
	var key int64
	if err := binary.Read(rand.Reader, binary.BigEndian, &key); err != nil {
		return err
	}
	if _, err := owner.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1::bigint)`, key); err != nil {
		return err
	}
	const query = `SELECT r.oid,r.rolname::text, NOT pg_catalog.pg_try_advisory_xact_lock($1::bigint)
	  FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND current_user=session_user
	    AND NOT pg_catalog.pg_is_in_recovery()`
	var actualOID uint32
	var actualName string
	var sameDatabase bool
	if err := seat.QueryRow(ctx, query, key).Scan(&actualOID, &actualName, &sameDatabase); err != nil {
		return errors.New("identify credential executor primary database")
	}
	if !sameDatabase || actualOID != executorOID || actualName != executorName {
		return errors.New(executorConnectionMismatch)
	}
	return nil
}

func (target WriterEnrollment) verifyExecutorPair(ctx context.Context, seat credentialWriterQueryer, pair credentialWriterPair) error {
	const query = `SELECT current_user=session_user AND session_user::text=$1 AND session_user::regrole::oid=$2
	  AND kaname.authority_role_actor_pair_ready_v1($3::oid,$4)
	  AND kaname.authority_role_actor_publication_matches_v1($5,$6,$7)`
	return requireCredentialWriterProof(ctx, seat, query, target.ExecutorRole, pair.executor, pair.runtime,
		target.RuntimeRole, target.Revision, target.Digest, target.Bundle.Identity().CatalogID)
}

func (target WriterEnrollment) verifyExecutorAdmission(ctx context.Context, seat *pgxpool.Conn, pair credentialWriterPair) error {
	return pgx.BeginTxFunc(ctx, seat, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		if err := target.verifyExecutorPair(ctx, tx, pair); err != nil {
			return err
		}
		id := target.Bundle.Identity()
		if err := verifyAccessKeyRegistrationAdmission(ctx, tx, pair.runtime, target.RuntimeRole, id, target.Revision, target.Digest); err != nil {
			return fmt.Errorf("verify AccessKey registration: %w", err)
		}
		if err := verifyUserTokenIssueAdmission(ctx, tx, pair.runtime, target.RuntimeRole, id, !target.Full); err != nil {
			return fmt.Errorf("verify UserToken Issue: %w", err)
		}
		query := stagedResetSecondFactorReadinessSQL
		args := []any{pair.runtime, target.RuntimeRole, id.ModelID, id.CatalogID, id.ProjectorVersion}
		if target.Full {
			query = fullResetSecondFactorReadinessSQL
			args = append(args, target.Revision, target.Digest)
		}
		if err := requireCredentialWriterProof(ctx, tx, query, args...); err != nil {
			return fmt.Errorf("verify ResetSecondFactor: %w", err)
		}
		if err := requireCredentialWriterProof(ctx, tx, `SELECT
			has_function_privilege(current_user,'kaname.record_operation_effect_v1(text,uuid,uuid,uuid)','EXECUTE')
			AND has_function_privilege(current_user,'kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)','EXECUTE')
			AND NOT has_function_privilege(current_user,'kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)','EXECUTE WITH GRANT OPTION')
			AND NOT has_function_privilege(current_user,'kaname.record_operation_effect_v1(text,uuid,uuid,uuid)','EXECUTE WITH GRANT OPTION')
			AND NOT has_function_privilege(current_user,'kaname.install_operation_executor_v1(regrole,regrole)','EXECUTE')
			AND NOT has_table_privilege(current_user,'kaname.operations','UPDATE,INSERT,DELETE')`); err != nil {
			return fmt.Errorf("verify operation executor: %w", err)
		}
		return authorityCatalogMatches(ctx, tx, target.Bundle)
	})
}

type credentialWriterQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func requireCredentialWriterProof(ctx context.Context, q credentialWriterQueryer, query string, args ...any) error {
	var ready bool
	if err := q.QueryRow(ctx, query, args...).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return kaname.ErrSemanticIdentityUnavailable
	}
	return nil
}
