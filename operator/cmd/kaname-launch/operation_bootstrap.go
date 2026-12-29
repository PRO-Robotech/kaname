// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

//go:embed operation_origin.sql
var checkProvisionedOrigin string

// Automatic activation requires the operator's one-use proof of a new
// managed CNPG database and the matching database-owner record.
type operationBootstrap struct {
	owner, runtime, executor databaseEvidence
	uid, revision, origin    string
	provisioningID           string
	versions                 []int64
	runtimeCheckStale        bool
	reserved                 bool
	verified                 *authorityCompletion
	authorityMode            string
	fullOriginConsumed       bool
	fullHandoff              *managedAuthorityHandoff
}

func newOperationBootstrap(owner, runtime, executor databaseEvidence, versions []int64) (*operationBootstrap, error) {
	mode, err := initializerAuthorityMode(os.LookupEnv(initializerAuthorityModeEnv))
	if err != nil {
		return nil, err
	}
	b := &operationBootstrap{
		owner: owner, runtime: runtime, executor: executor, authorityMode: mode,
		uid: os.Getenv("KANAME_INSTALLATION_UID"), versions: versions,
	}
	managedCNPG := os.Getenv("KANAME_INITIALIZER_CNPG") == "true"
	if id := os.Getenv(initialization.CreationIDEnv); managedCNPG && dborigin.ValidProvisioningID(id) {
		b.provisioningID = id
	}
	allowRefresh := managedCNPG && len(versions) != 0
	if allowRefresh && owner.Target.hasPrimaryIdentity() && executor.Target.hasPrimaryIdentity() &&
		owner.Target.DatabaseOID == executor.Target.DatabaseOID && !owner.Target.samePrimary(executor.Target) {
		// Both connections are renewed on every attempt of this container.
		return nil, errors.New("PostgreSQL migration and role-writer checks observed different primaries")
	}
	sameRuntimePrimary := owner.Target.samePrimary(runtime.Target)
	b.runtimeCheckStale = allowRefresh && !sameRuntimePrimary && owner.Target.samePrimary(executor.Target) &&
		runtime.Target.hasPrimaryIdentity() && runtime.Target.RoleOID != 0 &&
		owner.Target.DatabaseOID == runtime.Target.DatabaseOID && owner.Target.Port == runtime.Target.Port
	if revision := os.Getenv("KANAME_INITIALIZER_REVISION"); revision != "" && b.uid != "" && len(versions) != 0 &&
		(sameRuntimePrimary || b.runtimeCheckStale) && owner.Target.samePrimary(executor.Target) &&
		owner.Target.RoleOID != 0 && runtime.Target.RoleOID != 0 && executor.Target.RoleOID != 0 {
		// The revision covers the product image, launcher, configuration,
		// certificate revision and restart token. Bind it to the confirmed
		// provisioning event while allowing a replacement Pod to resume it.
		b.revision = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%q/%q/%q/%d/%d/%d/%v",
			b.uid, revision, b.provisioningID, owner.Target.RoleOID, runtime.Target.RoleOID, executor.Target.RoleOID, versions))))
		if mode == authorityModeFull {
			b.revision = fullInitializerPrefix + b.revision
		}
	}
	if mode == authorityModeFull && (b.revision == "" || b.provisioningID == "") {
		return nil, errFullAuthorityOrigin
	}
	return b, nil
}

// Use the same visibility and last-record semantics as the migration runner.
// Hold the ledger through the transition. No external calls under this lock.
func operationHistory(ctx context.Context, tx pgx.Tx) ([]int64, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('goose_db_version') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY goose_db_version IN SHARE MODE NOWAIT`); err != nil {
		return nil, err
	}
	var history []int64
	err := tx.QueryRow(ctx, `SELECT ARRAY(
		SELECT version_id FROM (
			SELECT DISTINCT ON (version_id) version_id, is_applied FROM ONLY goose_db_version
			WHERE version_id <> 0 ORDER BY version_id, id DESC
		) latest WHERE is_applied ORDER BY version_id)`).Scan(&history)
	return history, err
}

func (b *operationBootstrap) start(ctx context.Context, lock *pgx.Conn, operationWriterVerified bool) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var refreshRuntimeCheck bool
	requestRefresh := func(tx pgx.Tx, requireContinuity bool) error {
		if err := b.verifyRuntimeRefreshRole(ctx, tx, requireContinuity); err != nil {
			return err
		}
		refreshRuntimeCheck = true
		return nil
	}
	err := pgx.BeginFunc(ctx, lock, func(tx pgx.Tx) error {
		var provisioned, installed bool
		if err := tx.QueryRow(ctx, `SELECT
			EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname='kaname_bootstrap'),
			EXISTS (SELECT FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('kaname.delivery_protocol')
				AND attname='operation_epoch' AND attnum>0 AND NOT attisdropped)`).Scan(&provisioned, &installed); err != nil {
			return err
		}
		if installed && len(b.versions) == 0 {
			return errMissingOperationRelease
		}
		if !provisioned {
			if b.authorityMode == authorityModeFull {
				return errFullAuthorityOrigin
			}
			if b.runtimeCheckStale {
				if !operationWriterVerified && !b.canRefreshUnprovisionedRestart() {
					return errManagedUpPrimary
				}
				return requestRefresh(tx, !operationWriterVerified)
			}
			return nil
		}
		if _, err := tx.Exec(ctx, checkProvisionedOrigin); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT pg_temp._operation_bootstrap_origin_v1()`).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			if b.authorityMode == authorityModeFull {
				return errFullAuthorityOrigin
			}
			if b.runtimeCheckStale {
				return errOperationBootstrapChanged
			}
			return nil
		}
		var phase, uid, revision, provisioningID string
		var ledgerProof *string
		var unbound bool
		if err := tx.QueryRow(ctx, `SELECT c.origin::text, c.phase, c.installation_uid, coalesce(c.initializer,''), c.provisioning_id::text,
			c.migration_ledger, c.operation_instance IS NULL AND c.operation_epoch IS NULL
			FROM ONLY kaname_bootstrap.creation c WHERE c.singleton FOR UPDATE NOWAIT`).
			Scan(&b.origin, &phase, &uid, &revision, &provisioningID, &ledgerProof, &unbound); err != nil {
			return err
		}
		if err := b.checkAuthorityOrigin(phase, uid, revision, provisioningID); err != nil {
			return err
		}
		if phase == "consumed" && b.authorityMode == authorityModeFull {
			if !operationWriterVerified {
				return errFullAuthorityOrigin
			}
			state, err := readFullAuthorityStage(ctx, tx)
			if err != nil {
				return err
			}
			if state != fullAuthorityActive {
				return errFullAuthorityState
			}
			b.fullOriginConsumed = true
		}
		if phase == "retired" || phase == "consumed" {
			if b.runtimeCheckStale {
				if b.uid == "" || b.uid != uid || (phase == "consumed" && !operationWriterVerified) {
					return errOperationBootstrapChanged
				}
				return requestRefresh(tx, false)
			}
			return nil
		}
		resume := b.provisioningID != "" && b.provisioningID == provisioningID &&
			b.revision != "" && b.uid == uid
		switch phase {
		case "created":
			resume = resume && unbound && revision == "" && !installed && ledgerProof == nil
		case "started":
			resume = resume && revision == b.revision && unbound && !installed
		case "migrated":
			resume = resume && revision == b.revision && installed && ledgerProof != nil
		default:
			resume = false
		}
		if resume {
			// An importer already using AUTH makes automatic activation unsafe.
			if err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_xact_lock($1,$2)`,
				initializationLockNamespace, authorityHandoffKey).Scan(&resume); err != nil {
				return err
			}
		}
		if resume {
			var err error
			resume, err = b.verifyMigrationProgress(ctx, tx, phase, ledgerProof)
			if err != nil {
				return err
			}
		}
		if b.runtimeCheckStale {
			// Let the replacement Pod run its login check before reserving
			// AUTH or changing the durable phase, even if we cannot resume.
			if !resume {
				return errOperationBootstrapChanged
			}
			return requestRefresh(tx, false)
		}
		if !resume {
			if b.authorityMode == authorityModeFull {
				return errFullAuthorityOrigin
			}
			_, err := tx.Exec(ctx, `UPDATE ONLY kaname_bootstrap.creation
				SET phase='retired', operation_instance=NULL, operation_epoch=NULL WHERE singleton`)
			return err
		}
		// Retain AUTH on the INIT session after the transaction commits.
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1,$2)`,
			initializationLockNamespace, authorityHandoffKey); err != nil {
			return err
		}
		b.reserved = true
		if phase == "created" {
			_, err := tx.Exec(ctx, `UPDATE ONLY kaname_bootstrap.creation SET phase='started', initializer=$1 WHERE singleton`, b.revision)
			return err
		}
		return nil
	})
	if err != nil {
		b.reserved = false
	}
	if err == nil && refreshRuntimeCheck {
		return &initialization.RuntimeCheckStale{ID: b.runtimeCheckRefreshID()}
	}
	if err != nil && !errors.Is(err, errMissingOperationRelease) && !errors.Is(err, errOperationBootstrapChanged) &&
		!errors.Is(err, errManagedUpPrimary) && !errors.Is(err, errFullAuthorityOrigin) && !errors.Is(err, errFullAuthorityState) {
		return authorityDatabaseError("check the provisioned database origin", err)
	}
	return err
}

// The existing owner-only initializer value can distinguish FULL from the
// legacy untagged revision even before the first migration commits. A
// consumed origin retains the choice across revisions of the same installation.
func (b *operationBootstrap) checkAuthorityOrigin(phase, uid, revision, provisioningID string) error {
	if b.authorityMode != authorityModeFull {
		if strings.HasPrefix(revision, fullInitializerPrefix) {
			return errFullAuthorityOrigin
		}
		return nil
	}
	if b.uid == "" || b.uid != uid || b.provisioningID == "" || b.provisioningID != provisioningID {
		return errFullAuthorityOrigin
	}
	switch phase {
	case "created":
		if revision == "" {
			return nil
		}
	case "started", "migrated":
		if revision == b.revision && isFullInitializerRevision(revision) {
			return nil
		}
	case "consumed":
		if isFullInitializerRevision(revision) {
			return nil
		}
	}
	return errFullAuthorityOrigin
}

const authorityBaselineVersion int64 = 20261130153500

func (b *operationBootstrap) verifyMigrationProgress(ctx context.Context, tx pgx.Tx, phase string, proof *string) (bool, error) {
	if proof == nil {
		// A launcher that died before the first trusted commit left neither
		// application objects nor a Goose journal, including a version-zero row.
		var clean bool
		err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
			SELECT FROM pg_catalog.pg_namespace
			WHERE nspname NOT IN ('kaname_bootstrap','public','information_schema')
				AND nspname !~ '^pg_'
		) AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_depend d
			WHERE d.refclassid='pg_catalog.pg_namespace'::regclass AND d.refobjid='public'::regnamespace
		) AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_class WHERE relname='goose_db_version'
		)`).Scan(&clean)
		return clean, err
	}
	if phase == "created" || *proof == "" {
		return false, nil
	}
	var ledgerExists bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('goose_db_version') IS NOT NULL`).Scan(&ledgerExists); err != nil || !ledgerExists {
		return false, err
	}
	history, err := operationHistory(ctx, tx)
	if err != nil {
		return false, err
	}
	var stamp string
	if err := tx.QueryRow(ctx, "SELECT "+operationLedgerStamp).Scan(&stamp); err != nil || stamp != *proof {
		return false, err
	}
	if !matchingOperationHistory(history, b.versions) {
		return false, nil
	}
	installed := slices.Contains(history, operationMigrationVersion)
	if phase == "migrated" {
		if !installed {
			return false, nil
		}
		if len(history) == len(b.versions) {
			// A prior launcher may already have prepared authority after Up.
			return true, nil
		}
		// The operation migration binds its epoch at its own COMMIT. Later
		// migrations still have to commit before authority setup can begin.
		return b.verifyUnfinishedMigrationTail(ctx, tx)
	}
	if installed {
		return false, nil
	}
	return b.verifyUnpreparedAuthority(ctx, tx, slices.Contains(history, authorityBaselineVersion))
}

func (b *operationBootstrap) verifyUnfinishedMigrationTail(ctx context.Context, tx pgx.Tx) (bool, error) {
	binding, err := operationWriterBinding()
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, lockDeliveryProtocol); err != nil {
		return false, err
	}
	// The provisioning origin and the stamped Goose journal are already
	// locked. Also require the original, still fenced operation epoch.
	var pending bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p
		WHERE c.singleton AND p.singleton AND p.leased AND NOT p.pending AND p.response_review_pending
		AND (c.operation_instance,c.operation_epoch)=(p.operation_instance,p.operation_epoch)
		AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		AND p.operation_attachment COLLATE "C"=$1 AND p.operation_seal IS NULL AND p.operation_approved_epoch IS NULL
		FOR UPDATE OF p NOWAIT
	)`, binding).Scan(&pending)
	if err != nil || !pending {
		return false, err
	}
	return b.verifyUnpreparedAuthority(ctx, tx, true)
}

func (b *operationBootstrap) verifyUnpreparedAuthority(ctx context.Context, tx pgx.Tx, baselineInstalled bool) (bool, error) {
	// A previous launcher grants these columns before preparing authority.
	// Check effective privileges and rule out assuming a different role.
	var unprepared bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM pg_catalog.pg_roles r
		WHERE r.oid=$1::oid AND r.rolname=$2 AND r.rolcanlogin
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member=r.oid)
		AND NOT pg_catalog.has_column_privilege(r.oid, 'goose_db_version'::regclass, 'version_id', 'SELECT')
		AND NOT pg_catalog.has_column_privilege(r.oid, 'goose_db_version'::regclass, 'is_applied', 'SELECT')
	)`, b.runtime.Target.RoleOID, b.runtime.User).Scan(&unprepared); err != nil || !unprepared || !baselineInstalled {
		return unprepared, err
	}

	// The baseline creates this owner-only table. An enrolled actor is an
	// independent sign of a previous preparation, even after lost grants.
	var actorTable uint32
	err := tx.QueryRow(ctx, `SELECT c.oid
		FROM pg_catalog.pg_class c
		WHERE c.oid=pg_catalog.to_regclass('kaname.authority_role_actor_login')
		AND c.relowner=$1::oid AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition
		AND NOT (c.relhasrules OR c.relrowsecurity OR c.relhastriggers OR c.relhassubclass)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
			WHERE a.grantee<>c.relowner
		) AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_attribute x CROSS JOIN LATERAL pg_catalog.aclexplode(x.attacl) a
			WHERE x.attrelid=c.oid AND a.grantee<>c.relowner
		)`, b.owner.Target.RoleOID).Scan(&actorTable)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.authority_role_actor_login IN SHARE MODE NOWAIT`); err != nil {
		return false, err
	}
	err = tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('kaname.authority_role_actor_login')=$1::oid
		AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login)`, actorTable).Scan(&unprepared)
	return unprepared, err
}

// Without persisted operation or provisioning evidence, recognize only a
// later postmaster start on the same managed endpoint and WAL timeline.
func (b *operationBootstrap) canRefreshUnprovisionedRestart() bool {
	prior := b.runtime.Continuity
	return b.revision != "" && b.provisioningID == "" && b.runtime.HasSchema &&
		prior.SystemID != 0 && prior.Timeline != "" && !prior.HasBootstrap &&
		b.owner.Continuity == prior && b.executor.Continuity == prior &&
		b.owner.Target.Host == b.runtime.Target.Host &&
		b.owner.Target.PostmasterMicros > b.runtime.Target.PostmasterMicros
}

// The old db-check proved that this login could connect directly. A refresh
// is useful only if its OID and required privileges still agree with the live
// catalog of the verified migration session.
func (b *operationBootstrap) verifyRuntimeRefreshRole(ctx context.Context, tx pgx.Tx, requireContinuity bool) error {
	access, err := scanDatabaseAccess(tx.QueryRow(ctx, databaseRuntimeAccessQuery, b.runtime.Target.RoleOID, b.runtime.User))
	if errors.Is(err, pgx.ErrNoRows) {
		return errManagedUpPrimary
	}
	if err != nil {
		return err
	}
	if err := access.validate(access.database, b.runtime.User, runtimeDatabaseRole); err != nil {
		return fmt.Errorf("%w: %v", errManagedUpPrimary, err)
	}
	if b.runtime.HasSchema && !access.evidence.HasSchema {
		return errOperationBootstrapChanged
	}
	if requireContinuity {
		continuity, err := readDatabaseContinuity(ctx, tx, b.runtime.Target.RoleOID)
		if err != nil {
			return err
		}
		if continuity != b.runtime.Continuity || !access.evidence.Target.samePrimary(b.owner.Target) {
			return errManagedUpPrimary
		}
	}
	return nil
}

func (b *operationBootstrap) runtimeCheckRefreshID() string {
	// Identify the same directed transition across Pod replacements without
	// publishing the addresses or timing of the connected servers.
	evidence := fmt.Sprintf("%q/%q/%v/%v/%v", b.origin, b.revision, b.runtime.Target, b.owner.Target, b.runtime.Continuity)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(evidence)))
}

var errMissingOperationRelease = errors.New("the Kaname image does not support the installed operation execution protocol")
var errOperationBootstrapChanged = errors.New("provisioned database or enrollment changed before operation activation")

func (b *operationBootstrap) authority(ctx context.Context, db authorityCompletionReader) (*authorityCompletion, error) {
	var c *authorityCompletion
	var err error
	if b.authorityMode == authorityModeFull {
		if b.fullHandoff == nil || b.fullHandoff.fullApprovalID == "" {
			return nil, errFullAuthorityState
		}
		c, err = readFullAuthorityCompletion(ctx, db, b.runtime.User, b.executor.User, os.Getenv(bootstrapVerifierSHAEnv), b.fullHandoff.fullApprovalID)
	} else {
		c, err = readAuthorityCompletion(ctx, db, b.runtime.User, b.executor.User, os.Getenv(bootstrapVerifierSHAEnv))
	}
	if err != nil {
		return nil, err
	}
	if c == nil || c.runtimeOID != b.runtime.Target.RoleOID || c.executorOID != b.executor.Target.RoleOID ||
		(b.authorityMode != authorityModeFull && (!c.projectEnrolled || !c.roleEnrolled)) {
		return nil, errOperationBootstrapChanged
	}
	if err := requireOperationEnrollment(ctx, db, c.runtimeOID, c.executorOID); err != nil {
		return nil, err
	}
	return c, nil
}

func (b *operationBootstrap) verifyAuthority(ctx context.Context, owner authorityCompletionReader, writer *pgx.Conn) error {
	if !b.reserved && b.authorityMode != authorityModeFull {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	verifyRole := func(conn authorityCompletionReader, expected databaseEvidence, role databaseRole) error {
		access, err := scanDatabaseAccess(conn.QueryRow(ctx, databaseAccessQuery))
		if err != nil || access.evidence.Target != expected.Target {
			return errOperationBootstrapChanged
		}
		return access.validate(os.Getenv("KANAME_PG_DATABASE"), expected.User, role)
	}
	if err := verifyRole(owner, b.owner, migratorDatabaseRole); err != nil {
		return err
	}
	c, err := b.authority(ctx, owner)
	if err != nil {
		return err
	}
	if b.authorityMode == authorityModeFull {
		if err := verifyRole(writer, b.executor, roleWriterDatabaseRole); err != nil {
			return err
		}
		if err := c.verifyFullExecutor(ctx, writer, b.runtime.User, b.executor.User); err != nil {
			return err
		}
		b.verified = c
		return nil
	}
	ready, err := c.executorReady(ctx, writer, b.runtime.User, b.executor.User)
	if err != nil {
		return err
	}
	if !ready {
		return errOperationBootstrapChanged
	}
	if err := verifyRole(writer, b.executor, roleWriterDatabaseRole); err != nil {
		return err
	}
	if err := requireGroupAuthority(ctx, writer, b.runtime.User, b.executor.User); err != nil {
		return err
	}
	if err := requireProjectAuthority(ctx, writer, b.runtime.User); err != nil {
		return err
	}
	b.verified = c
	return nil
}

// The migration and the authority checks use other connections. Only the
// original INIT+AUTH session can consume the proof. A failed COMMIT is
// resolved on the next initialization by reading the durable phase again.
func (b *operationBootstrap) finish(ctx context.Context, lock *pgx.Conn) error {
	if !b.reserved {
		return nil
	}
	if b.provisioningID == "" || b.verified == nil {
		return errOperationBootstrapChanged
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var finish authorityWriteConnection = lock
	if b.authorityMode == authorityModeFull {
		if b.fullHandoff == nil {
			return errFullAuthorityState
		}
		finish = managedAuthorityOwner{Conn: lock, handoff: b.fullHandoff, parent: true}
	}
	err := pgx.BeginFunc(ctx, finish, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '1s'`); err != nil {
			return err
		}
		if b.authorityMode == authorityModeFull {
			// Lifecycle commands take the exclusive version of this barrier.
			// The parent already holds INIT and AUTH and cannot use the fresh
			// owner drain. Protect catalog reads from both writer paths.
			var held bool
			if err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_xact_lock_shared(1262569283,0)`).Scan(&held); err != nil || !held {
				return errFullAuthorityState
			}
			if _, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.catalog_module, ONLY kaname.catalog_resource,
				ONLY kaname.catalog_verb, ONLY kaname.publication_model_revision IN SHARE MODE NOWAIT`); err != nil {
				return err
			}
		}
		history, err := operationHistory(ctx, tx)
		if err != nil {
			return err
		}
		if len(history) == 0 || !slices.Equal(b.versions, history) {
			return errOperationBootstrapChanged
		}
		if _, err := tx.Exec(ctx, lockDeliveryProtocol); err != nil {
			return err
		}
		var generation, instance, epoch string
		if err := tx.QueryRow(ctx, `SELECT p.generation::text, p.operation_instance::text, p.operation_epoch::text
			FROM ONLY kaname.delivery_protocol p WHERE p.singleton AND p.response_review_pending
			AND p.leased AND NOT p.pending
			AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
			FOR UPDATE OF p NOWAIT`).Scan(&generation, &instance, &epoch); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT kaname_reconcile._operation_bootstrap_origin_v1()`).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errOperationBootstrapChanged
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM ONLY kaname_bootstrap.creation WHERE singleton AND provisioning_id=$1::uuid)`,
			b.provisioningID).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errOperationBootstrapChanged
		}
		c, err := b.authority(ctx, tx)
		if err != nil {
			return err
		}
		if *c != *b.verified {
			return errOperationBootstrapChanged
		}
		return b.consume(ctx, tx, generation, instance, epoch)
	})
	if err != nil && !errors.Is(err, errOperationBootstrapChanged) && !errors.Is(err, errFullAuthorityState) {
		return authorityDatabaseError("activate the provisioned operation protocol", err)
	}
	return err
}

func (b *operationBootstrap) consume(ctx context.Context, tx pgx.Tx, generation, instance, epoch string) error {
	if b.provisioningID == "" {
		return errOperationBootstrapChanged
	}
	binding, err := operationWriterBinding()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY goose_db_version IN SHARE MODE NOWAIT`); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname_bootstrap.creation SET phase='consumed'
		WHERE singleton AND phase='migrated' AND installation_uid=$1 AND origin=$2::uuid
		AND initializer=$3 AND operation_instance=$4::uuid AND operation_epoch=$5::uuid
		AND database_oid=$6::oid AND owner_oid=$7::oid AND target_version=$8 AND provisioning_id=$9::uuid
		AND migration_ledger=`+operationLedgerStamp,
		b.uid, b.origin, b.revision, instance, epoch, b.owner.Target.DatabaseOID, b.owner.Target.RoleOID, operationMigrationVersion, b.provisioningID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errOperationBootstrapChanged
	}
	if _, err := tx.Exec(ctx, lockOperationGuards); err != nil {
		return err
	}
	tag, err = tx.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
		SET response_review_pending=false, operation_approved_epoch=operation_epoch
		WHERE singleton AND generation=$1::uuid AND leased AND NOT pending AND response_review_pending
		AND operation_attachment=$6 AND operation_seal IS NULL
		AND `+operationGuardsSQL+`
		AND operation_instance=$2::uuid AND operation_epoch=$3::uuid
		AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		AND pg_catalog.has_table_privilege($4::oid,'kaname.operation_execution_instance','SELECT')
		AND pg_catalog.has_function_privilege($4::oid,'kaname.operation_revocation_intent_v1(text,bytea,jsonb)','EXECUTE')
		AND pg_catalog.has_function_privilege($5::oid,'kaname.record_operation_effect_v1(text,uuid,uuid,uuid)','EXECUTE')
		AND pg_catalog.has_function_privilege($5::oid,'kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)','EXECUTE')
		AND NOT pg_catalog.has_function_privilege($4::oid,'kaname.record_operation_effect_v1(text,uuid,uuid,uuid)','EXECUTE')
		AND NOT pg_catalog.has_function_privilege($4::oid,'kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)','EXECUTE')`,
		generation, instance, epoch, b.runtime.Target.RoleOID, b.executor.Target.RoleOID, binding)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errOperationBootstrapChanged
	}
	return nil
}
