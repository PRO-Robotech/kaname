// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var errOperationEnrollmentSchema = errors.New("operation executor enrollment requires a complete operation execution schema")
var errOperationEnrollmentPrivileges = errors.New("operation executor privileges do not match the enrolled Gen1 role pair")

type operationEnrollmentState struct {
	present, complete, ready, ledger bool
}

// Serialize the handoff with trigger DDL. An ordinary operation can still
// take ROW EXCLUSIVE. The final UPDATE also checks the function bodies and
// privileges in its own snapshot after validating the enrolled role pair.
const lockOperationGuards = `LOCK TABLE ONLY kaname.operations IN SHARE UPDATE EXCLUSIVE MODE NOWAIT`

// Both checks run as the schema owner. Inspect the catalog without calling
// the functions being verified. A function name alone cannot establish the
// enabled mode, event, row predicate or body of an installed guard.
const operationGuardsSQL = `(
	WITH guards(name, function_name, kind, definer, digest) AS (VALUES
		('operation_execution_admission','initialize_operation_execution',7,false,
		 '49f0cf24d98ff5257ad9f1512823378996297a2d6866d8d9b556d9e89bca8198'),
		('operation_execution_terminal','guard_operation_terminal',17,true,
		 '1a15249c48bb94f60fe14c37a045cc8998baa9378660b10eb061f09971ac6aca')
	)
	SELECT count(*)=2
	FROM guards g
	JOIN pg_catalog.pg_trigger t ON t.tgname=g.name
	JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
	JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid
	WHERE c.oid=pg_catalog.to_regclass('kaname.operations')
		AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
		AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhassubclass OR c.relispartition OR c.relhasrules)
		AND t.tgenabled='A' AND t.tgtype=g.kind AND t.tgparentid=0 AND t.tgconstraint=0
		AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
		AND t.tgnargs=0 AND pg_catalog.octet_length(t.tgargs)=0 AND t.tgattr=''::int2vector
		AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
		AND CASE WHEN g.kind=7 THEN t.tgqual IS NULL ELSE t.tgqual IS NOT NULL
			AND pg_catalog.strpos(pg_catalog.pg_get_triggerdef(t.oid,false),
				' FOR EACH ROW WHEN (((NOT old.done) AND new.done)) EXECUTE FUNCTION ')>0 END
		AND f.pronamespace=c.relnamespace AND f.proname=g.function_name AND f.proowner=c.relowner
		AND f.prokind='f' AND f.prorettype='pg_catalog.trigger'::regtype AND f.prosecdef=g.definer
		AND f.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
		AND f.provolatile='v' AND f.proparallel='u' AND f.pronargs=0
		AND NOT (f.proretset OR f.proisstrict OR f.proleakproof)
		AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(f.prosrc,'UTF8')),'hex')=g.digest
		AND NOT EXISTS (
			SELECT FROM pg_catalog.aclexplode(coalesce(f.proacl,pg_catalog.acldefault('f',f.proowner))) a
			WHERE a.grantee<>f.proowner
		)
)`

// Use the enrolled LOGIN pair, including its OIDs, under the same transaction
// as the approved transition. A new LOGIN with a recycled name is not the pair.
func verifyOperationActivation(ctx context.Context, tx pgx.Tx, runtime string, pods []string) error {
	var runtimeOID, executorOID uint32
	var writer string
	if err := tx.QueryRow(ctx, `SELECT r.oid,w.oid,w.rolname::text
		FROM ONLY kaname.authority_role_actor_login a
		JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(a.runtime_oid,a.runtime_name)
		JOIN pg_catalog.pg_roles w ON (w.oid,w.rolname)=(a.role_oid,a.role_name)
		WHERE a.singleton AND r.rolname::text=$1
		AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
		AND kaname._authority_role_actor_ordinary_login_v1(w.oid)
		FOR SHARE OF a NOWAIT`, runtime).Scan(&runtimeOID, &executorOID, &writer); err != nil {
		return err
	}
	if err := requireOperationEnrollment(ctx, tx, runtimeOID, executorOID); err != nil {
		return err
	}
	applications := make([]string, len(pods))
	for index, uid := range pods {
		applications[index] = responseReviewApplicationPrefix + uid
	}
	var drained bool
	if err := tx.QueryRow(ctx, responseReviewSessionsDrained, writer, applications).Scan(&drained); err != nil {
		return err
	}
	if !drained {
		return errResponseReviewSessions
	}
	return nil
}

const operationEnrollmentPrivileges = `WITH functions(oid, grantee) AS (
	VALUES
		(pg_catalog.to_regprocedure('kaname.operation_revocation_intent_v1(text,bytea,jsonb)'), $1::oid),
		(pg_catalog.to_regprocedure('kaname.record_operation_effect_v1(text,uuid,uuid,uuid)'), $2::oid),
		(pg_catalog.to_regprocedure('kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid)'), $2::oid),
		(pg_catalog.to_regprocedure('kaname.install_operation_executor_v1(regrole,regrole)'), NULL::oid)
), objects AS (
	SELECT pg_catalog.to_regclass('kaname.operation_execution_instance') AS instance,
		pg_catalog.to_regclass('kaname.operations') AS operations,
		(SELECT count(*) FROM pg_catalog.pg_attribute
		 WHERE attrelid=pg_catalog.to_regclass('kaname.delivery_protocol') AND attnum>0 AND NOT attisdropped
		   AND attname IN ('operation_instance','operation_epoch','operation_attachment','operation_seal','operation_timeline','operation_approved_epoch')) AS operation_columns,
		(SELECT relowner FROM pg_catalog.pg_class
		 WHERE oid=pg_catalog.to_regclass('kaname.authority_writer_protocol')) AS owner
)
SELECT o.operation_columns>0 OR o.instance IS NOT NULL OR EXISTS (SELECT FROM functions WHERE oid IS NOT NULL),
	o.operation_columns=6 AND o.instance IS NOT NULL AND o.operations IS NOT NULL
		AND ` + operationGuardsSQL + `
		AND NOT EXISTS (SELECT FROM functions WHERE oid IS NULL),
	($1<>$2
	 AND pg_catalog.has_schema_privilege($1, 'kaname', 'USAGE')
	 AND pg_catalog.has_schema_privilege($2, 'kaname', 'USAGE')
	 AND pg_catalog.has_table_privilege($1, o.instance, 'SELECT')
	 AND NOT pg_catalog.has_any_column_privilege($2, o.operations, 'INSERT,UPDATE')
	 AND NOT pg_catalog.has_table_privilege($2, o.operations, 'DELETE,TRUNCATE')
	 AND NOT EXISTS (
		SELECT FROM functions f LEFT JOIN pg_catalog.pg_proc p ON p.oid=f.oid
		WHERE p.oid IS NULL OR p.proowner IS DISTINCT FROM o.owner
		   OR (f.grantee IS NOT NULL AND NOT pg_catalog.has_function_privilege(f.grantee, f.oid, 'EXECUTE'))
		   OR (f.grantee IS DISTINCT FROM $1 AND pg_catalog.has_function_privilege($1, f.oid, 'EXECUTE'))
		   OR (f.grantee IS DISTINCT FROM $2 AND pg_catalog.has_function_privilege($2, f.oid, 'EXECUTE'))
		   OR EXISTS (
			SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f',p.proowner))) a
			WHERE a.grantee<>p.proowner AND (a.grantee IS DISTINCT FROM f.grantee OR a.is_grantable)
		   )
	 )) IS TRUE,
	pg_catalog.to_regclass('goose_db_version') IS NOT NULL
FROM objects o`

func readOperationEnrollment(ctx context.Context, db authorityCompletionReader, runtimeOID, executorOID uint32) (operationEnrollmentState, error) {
	var state operationEnrollmentState
	if err := db.QueryRow(ctx, operationEnrollmentPrivileges, runtimeOID, executorOID).
		Scan(&state.present, &state.complete, &state.ready, &state.ledger); err != nil {
		return state, authorityDatabaseError("check the Gen1 operation executor enrollment", err)
	}
	return state, nil
}

func requireOperationEnrollment(ctx context.Context, db authorityCompletionReader, runtimeOID, executorOID uint32) error {
	state, err := readOperationEnrollment(ctx, db, runtimeOID, executorOID)
	if err != nil {
		return err
	}
	if !state.complete {
		return errOperationEnrollmentSchema
	}
	if !state.ready {
		return errOperationEnrollmentPrivileges
	}
	return nil
}

// The credential-writer command already enrolls the executor on a fresh
// installation. Upgrades with a verified pair only need the operation step.
func ensureOperationEnrollment(ctx context.Context, owner authorityWriteConnection, pair *authorityCompletion) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	state, err := readOperationEnrollment(ctx, owner, pair.runtimeOID, pair.executorOID)
	if err != nil {
		return err
	}
	if !state.present && state.ledger {
		// Dropping the protocol objects cannot make an applied migration look
		// like an older release. Use the latest record, including a Down.
		if err := owner.QueryRow(ctx, `SELECT coalesce((
			SELECT is_applied FROM ONLY goose_db_version WHERE version_id=$1 ORDER BY id DESC LIMIT 1
		),false)`, operationMigrationVersion).Scan(&state.present); err != nil {
			return authorityDatabaseError("read the operation executor migration history", err)
		}
	}
	if !state.present {
		return nil
	}
	if !state.complete {
		return errOperationEnrollmentSchema
	}
	if state.ready {
		return nil
	}
	return pgx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// The product installer performs its own owner check, drain and pair
		// validation. It must run first in a fresh owner transaction.
		if _, err := tx.Exec(ctx, `SELECT kaname.install_operation_executor_v1($1::oid::regrole,$2::oid::regrole)`,
			pair.runtimeOID, pair.executorOID); err != nil {
			return authorityDatabaseError("install the Gen1 operation executor", err)
		}
		return requireOperationEnrollment(ctx, tx, pair.runtimeOID, pair.executorOID)
	})
}
