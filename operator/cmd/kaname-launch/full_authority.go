// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	initializerAuthorityModeEnv = "KANAME_INITIALIZER_AUTHORITY_MODE"
	authorityModeFull           = "FULL"
	fullInitializerPrefix       = authorityModeFull + ":"
)

var (
	errInitializerAuthorityMode = errors.New("KANAME_INITIALIZER_AUTHORITY_MODE must be FULL when set")
	errFullAuthorityOrigin      = errors.New("FULL authority requires the original managed FULL database provisioning")
	errFullAuthorityState       = errors.New("PostgreSQL authority state does not match the managed FULL initialization")
)

func initializerAuthorityMode(value string, present bool) (string, error) {
	if !present {
		return "", nil
	}
	if value != authorityModeFull {
		return "", errInitializerAuthorityMode
	}
	return value, nil
}

func isFullInitializerRevision(revision string) bool {
	digest, ok := strings.CutPrefix(revision, fullInitializerPrefix)
	if !ok || digest != strings.ToLower(digest) {
		return false
	}
	raw, err := hex.DecodeString(digest)
	return err == nil && len(raw) == 32
}

type fullAuthorityStage int

const (
	fullAuthorityUninitialized fullAuthorityStage = iota + 1
	fullAuthorityBootstrapped
	fullAuthorityPrepared
	fullAuthorityActive
)

func selectFullAuthorityStage(phase, enforcement string, required, staged int) (fullAuthorityStage, error) {
	switch {
	case phase == "uninitialized" && enforcement == "compatibility" && required == 1 && staged == 1:
		return fullAuthorityUninitialized, nil
	case phase == "prepared" && enforcement == "compatibility" && required == 1 && staged == 1:
		return fullAuthorityBootstrapped, nil
	case phase == "prepared" && enforcement == "compatibility" && required == 1 && staged == 2:
		return fullAuthorityPrepared, nil
	case phase == "active" && enforcement == "strict" && required == 2 && staged == 2:
		return fullAuthorityActive, nil
	default:
		return 0, errFullAuthorityState
	}
}

func readFullAuthorityStage(ctx context.Context, owner authorityCompletionReader) (fullAuthorityStage, error) {
	const state = `SELECT i.phase,p.enforcement,c.required_contract,c.staged_contract
		FROM ONLY kaname.authority_semantic_identity i
		CROSS JOIN ONLY kaname.authority_writer_protocol p
		CROSS JOIN ONLY kaname.authority_writer_contract c
		WHERE i.singleton AND p.singleton AND c.singleton AND p.protocol_version=1
		AND NOT EXISTS (SELECT FROM ONLY kaname.publication_model_revision)
		AND NOT EXISTS (SELECT FROM ONLY kaname.authority_project_create_executor)
		AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_gen1_installation)
		AND NOT EXISTS (SELECT FROM ONLY kaname.authority_module_seed_approval WHERE writer_contract<>2)
		AND (i.phase='uninitialized' AND i.protocol_version=0
			AND i.model_id IS NULL AND i.catalog_id IS NULL AND i.projector_version IS NULL
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_bundle_handoff)
		OR i.phase IN ('prepared','active') AND EXISTS (SELECT FROM kaname.authority_protocol_read_bundle()))
		AND (c.required_contract=2 OR (
			NOT EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_account_create_executor)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_group_create_executor)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_sa_create_executor)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_sa_key_bootstrap_pin)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_module_seed_approval)
		))`
	var phase, enforcement string
	var required, staged int
	if err := owner.QueryRow(ctx, state).Scan(&phase, &enforcement, &required, &staged); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, errFullAuthorityState
		}
		return 0, authorityDatabaseError("read the managed FULL authority stage", err)
	}
	return selectFullAuthorityStage(phase, enforcement, required, staged)
}

// Only the originally provisioned installation may enter this routine.
// Each child command revalidates its input and commits under the INIT/AUTH
// handoff. After an interrupted commit, the next initializer reads the stage.
func (a authorityPreparation) prepareFull(ctx context.Context) error {
	stage, err := readFullAuthorityStage(ctx, a.owner)
	if err != nil {
		return err
	}
	if a.handoff.fullOriginConsumed && stage != fullAuthorityActive {
		return errFullAuthorityState
	}
	if stage == fullAuthorityUninitialized || stage == fullAuthorityBootstrapped {
		if err := a.run(ctx, "", "bootstrap", "--runtime-role", a.runtimeRole, "--image-only"); err != nil {
			return err
		}
		if err := a.run(ctx, "", "stage-full", "--image-only"); err != nil {
			return err
		}
	}
	if stage != fullAuthorityActive {
		if err := a.run(ctx, "", "activate-full", "--image-only"); err != nil {
			return err
		}
	}
	if err := a.run(ctx, "", "verify-full", "--image-only"); err != nil {
		return err
	}
	var approved bool
	if err := a.owner.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.authority_module_seed_approval)`).Scan(&approved); err != nil {
		return authorityDatabaseError("locate the FULL seed approval", err)
	}
	if approved || a.handoff.fullOriginConsumed {
		// An approval is written last. Never repair writer enrollment after
		// it was confirmed, including on a replacement Pod or rollout.
		complete, err := readFullAuthorityCompletion(ctx, a.owner, a.runtimeRole, a.executorRole, a.verifier, "")
		if err != nil {
			return err
		}
		if complete == nil {
			return errFullAuthorityState
		}
		if err := complete.verifyFullExecutor(ctx, a.executor, a.runtimeRole, a.executorRole); err != nil {
			return err
		}
		if err := requireOperationEnrollment(ctx, a.owner, complete.runtimeOID, complete.executorOID); err != nil {
			return err
		}
	} else if err := a.enrollFullWriters(ctx); err != nil {
		return err
	}
	return a.stageFullModuleSeed(ctx)
}

func (a authorityPreparation) enrollFullWriters(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	// Some credential enrollment steps commit separately. The product
	// installers resume the same pair and fail if a different pair is present.
	var matches bool
	if err := a.owner.QueryRow(ctx, `SELECT
		NOT EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login
			WHERE (runtime_oid,runtime_name,role_oid,role_name) IS DISTINCT FROM ($1::oid,$2::name,$3::oid,$4::name))
		AND NOT EXISTS (
			SELECT runtime_oid,runtime_name,executor_oid,executor_name FROM ONLY kaname.authority_group_create_executor
			UNION ALL
			SELECT runtime_oid,runtime_name,executor_oid,executor_name FROM ONLY kaname.authority_account_create_executor
			UNION ALL
			SELECT runtime_oid,runtime_name,executor_oid,executor_name FROM ONLY kaname.authority_sa_create_executor
			EXCEPT SELECT $1::oid,$2::name,$3::oid,$4::name
		)
		AND NOT EXISTS (SELECT FROM ONLY kaname.authority_sa_key_bootstrap_pin
			WHERE runtime_oid<>$1::oid OR pem_sha256 IS DISTINCT FROM nullif($5::text,''))`,
		a.handoff.Runtime.OID, a.runtimeRole, a.handoff.Executor.OID, a.executorRole, a.verifier).Scan(&matches); err != nil {
		return authorityDatabaseError("check interrupted FULL writer enrollment", err)
	}
	if !matches {
		return errFullAuthorityState
	}
	enrollment := []string{"--full", "--image-only", "--runtime-role", a.runtimeRole,
		"--executor-role", a.executorRole, "--executor-dsn-from-env", authorityExecutorDSNEnv}
	for _, action := range []string{"enroll-credential-writers", "enroll-user-unblock"} {
		if err := a.run(ctx, a.executorDSN, action, enrollment...); err != nil {
			return err
		}
	}
	if err := a.installFullCreationAuthority(ctx); err != nil {
		return err
	}
	if err := a.installFullUserMetadata(ctx); err != nil {
		return err
	}
	serviceAccountEnrollment := enrollment
	if a.verifier != "" {
		serviceAccountEnrollment = append(serviceAccountEnrollment, "--bootstrap-pem-sha256", a.verifier)
	}
	if err := a.run(ctx, a.executorDSN, "enroll-service-account-writers", serviceAccountEnrollment...); err != nil {
		return err
	}
	return a.run(ctx, a.executorDSN, "enroll-module-seed", enrollment...)
}

func (a authorityPreparation) installFullCreationAuthority(ctx context.Context) error {
	runtimeOID, executorOID := a.handoff.Runtime.OID, a.handoff.Executor.OID
	err := pgx.BeginFunc(ctx, a.owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		const enrollGroup = `SELECT kaname.authority_group_create_install_v1($1::oid::regrole,$2::oid::regrole)
			WHERE NOT EXISTS (SELECT FROM ONLY kaname.authority_group_create_executor)`
		if _, err := tx.Exec(ctx, enrollGroup, runtimeOID, executorOID); err != nil {
			return err
		}
		const enrollAccount = `SELECT kaname.authority_account_create_install_v1($1::oid::regrole,$2::oid::regrole)
			WHERE NOT EXISTS (SELECT FROM ONLY kaname.authority_account_create_executor)`
		_, err := tx.Exec(ctx, enrollAccount, runtimeOID, executorOID)
		return err
	})
	if err != nil {
		return authorityDatabaseError("install the FULL group and account creation commands", err)
	}
	return nil
}

func (a authorityPreparation) installFullUserMetadata(ctx context.Context) error {
	// The metadata installer performs its own drain on a fresh transaction.
	err := pgx.BeginFunc(ctx, a.owner, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT kaname.authority_metadata_user_install_v1($1::oid::regrole,$2::oid::regrole,true)`,
			a.handoff.Runtime.OID, a.handoff.Executor.OID)
		return err
	})
	if err != nil {
		return authorityDatabaseError("install the FULL user metadata command", err)
	}
	return nil
}

func (a authorityPreparation) stageFullModuleSeed(ctx context.Context) error {
	command, err := newAuthorityCommand(ctx, a.handoff, a.ownerDSN, "", "stage-module-seed", "--full", "--image-only")
	if err != nil {
		return err
	}
	var output bytes.Buffer
	command.Stdout = &output
	if err := runMigratorCommand(ctx, command, "authority-bundle stage-module-seed"); err != nil {
		return err
	}
	// The release command emits one receipt for the embedded IAM document.
	// Use its exact approved row during both verification and origin consumption.
	approvalID, err := fullSeedApprovalID(output.Bytes())
	if err != nil {
		return err
	}
	a.handoff.fullApprovalID = approvalID
	return nil
}

func fullSeedApprovalID(output []byte) (string, error) {
	var receipt struct {
		Action         string `json:"action"`
		Status         string `json:"status"`
		Module         string `json:"module"`
		Selection      string `json:"selection"`
		ApprovalID     string `json:"approval_id"`
		WriterContract int    `json:"writer_contract"`
	}
	if json.Unmarshal(output, &receipt) != nil || receipt.Action != "stage-module-seed" || receipt.Status != "staged" ||
		receipt.Module != "iam" || receipt.Selection != "image-own" || receipt.WriterContract != 2 ||
		!deliveryUUID.MatchString(receipt.ApprovalID) || receipt.ApprovalID == "00000000-0000-0000-0000-000000000000" {
		return "", errFullAuthorityState
	}
	return receipt.ApprovalID, nil
}

func readFullAuthorityCompletion(ctx context.Context, owner authorityCompletionReader, runtimeRole, executorRole, verifier, approvalID string) (*authorityCompletion, error) {
	const query = `SELECT runtime.oid, executor.oid, bundle.model_id, bundle.catalog_id, bundle.projector_version, approval.approval_id::text
		FROM ONLY kaname.authority_role_actor_login AS pair
		JOIN pg_catalog.pg_roles AS runtime ON (runtime.oid, runtime.rolname)=(pair.runtime_oid, pair.runtime_name)
		JOIN pg_catalog.pg_roles AS executor ON (executor.oid, executor.rolname)=(pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_account_create_executor AS account
			ON (account.runtime_oid, account.runtime_name, account.executor_oid, account.executor_name)=
			   (pair.runtime_oid, pair.runtime_name, pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_group_create_executor AS group_writer
			ON (group_writer.runtime_oid, group_writer.runtime_name, group_writer.executor_oid, group_writer.executor_name)=
			   (pair.runtime_oid, pair.runtime_name, pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_sa_create_executor AS service_account
			ON (service_account.runtime_oid, service_account.runtime_name, service_account.executor_oid, service_account.executor_name)=
			   (pair.runtime_oid, pair.runtime_name, pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_sa_key_bootstrap_pin AS pin ON pin.runtime_oid=pair.runtime_oid
		CROSS JOIN kaname.authority_protocol_read_bundle() AS bundle
		JOIN ONLY kaname.authority_module_seed_approval AS approval ON
			(approval.model_id, approval.catalog_id, approval.projector_version)=(bundle.model_id, bundle.catalog_id, bundle.projector_version)
		WHERE pair.singleton AND account.singleton AND group_writer.singleton AND service_account.singleton AND pin.singleton
			AND runtime.rolname::text=$1 AND executor.rolname::text=$2
			-- Disabling mint leaves the original enrollment in place.
			-- A configured verifier must still match that exact pin.
			AND runtime.oid<>executor.oid AND ($3::text='' OR pin.pem_sha256=$3)
			AND kaname._authority_role_actor_ordinary_login_v1(runtime.oid)
			AND kaname._authority_role_actor_ordinary_login_v1(executor.oid)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE roleid=executor.oid)
			AND NOT EXISTS (SELECT FROM ONLY kaname.publication_model_revision)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_project_create_executor)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_gen1_installation)
			AND kaname.authority_full_contract_validate_v3(bundle.model_id,bundle.catalog_id,bundle.projector_version) IS TRUE
			AND approval.module='iam' AND approval.selection='image-own' AND approval.writer_contract=2
			AND approval.publication_revision IS NULL AND approval.publication_digest IS NULL
			AND (nullif($4::text,'') IS NULL OR approval.approval_id=nullif($4::text,'')::uuid)
			AND pg_catalog.has_schema_privilege(executor.oid, 'kaname', 'USAGE')
			AND NOT EXISTS (
				SELECT FROM (VALUES
					('authority_module_seed_execute_ready_v1(oid,text,integer,text,text,text,bigint,text)'),
					('authority_user_unblock_full_ready_v1(oid,text,text,text,text,bigint,text)'),
					('authority_access_key_registration_ready_v1(oid,text,text,text,text,bigint,text)'),
					('authority_user_token_issue_ready_v1()'),
					('authority_reset_second_factor_full_ready_v1(oid,text,text,text,text,bigint,text)'),
					('authority_group_create_ready_v1(oid,text)'),
					('authority_account_create_ready_v1(oid,text)'),
					('authority_metadata_user_access_label_ready_v1()'),
					('authority_sa_create_ready_v1(oid,text)'),
					('authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)')
				) expected(signature)
				WHERE pg_catalog.has_function_privilege(executor.oid, 'kaname.'||signature, 'EXECUTE') IS NOT TRUE
			)
			ORDER BY approval.approval_id LIMIT 1`
	var found authorityCompletion
	err := owner.QueryRow(ctx, query, runtimeRole, executorRole, verifier, approvalID).
		Scan(&found.runtimeOID, &found.executorOID, &found.modelID, &found.catalogID, &found.projector, &found.fullApprovalID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, authorityDatabaseError("read completed Kaname FULL authority preparation", err)
	}
	return &found, nil
}

func (c authorityCompletion) verifyFullExecutor(ctx context.Context, executor *pgx.Conn, runtimeRole, executorRole string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var ready bool
	err := pgx.BeginTxFunc(ctx, executor, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		// Match the writer enrollment checks on the same product barrier.
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock_shared(1262569283,0)`); err != nil {
			return err
		}
		const verify = `SELECT current_user=session_user AND session_user::text=$2 AND session_user::regrole::oid=$1
			AND kaname.authority_role_actor_pair_ready_v1($3::oid,$4::text)
			AND kaname.authority_role_actor_publication_matches_v1(0,'',$6)
			AND kaname.authority_module_seed_execute_ready_v1($3,$4,2,$5,$6,$7,0,'')
			AND kaname.authority_user_unblock_full_ready_v1($3,$4,$5,$6,$7,0,'')
			AND kaname.authority_access_key_registration_ready_v1($3,$4,$5,$6,$7,0,'')
			AND kaname.authority_user_token_issue_ready_v1()
			AND kaname.authority_reset_second_factor_full_ready_v1($3,$4,$5,$6,$7,0,'')
			AND kaname.authority_group_create_ready_v1($3,$4)
			AND kaname.authority_account_create_ready_v1($3,$4)
			AND kaname.authority_metadata_user_access_label_ready_v1()
			AND kaname.authority_sa_create_ready_v1($3,$4)
			AND kaname.authority_sa_key_issue_ready_v1($3,$4,$5,$6,$7,0,'')
			AND NOT pg_catalog.has_any_column_privilege(current_user,'kaname.groups','INSERT')`
		return tx.QueryRow(ctx, verify, c.executorOID, executorRole, c.runtimeOID, runtimeRole, c.modelID, c.catalogID, c.projector).Scan(&ready)
	})
	if err != nil {
		return authorityDatabaseError("verify the FULL writer LOGIN enrollment", err)
	}
	if !ready {
		return errFullAuthorityState
	}
	return nil
}
