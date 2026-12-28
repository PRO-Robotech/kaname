// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/schemaguard"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const operationExecutionInsert = `INSERT INTO kaname.operations(id,description,created_at,done,metadata_type,metadata_data)
	VALUES ($1,'synthetic operation',clock_timestamp()-interval '1 day',$2,'type.googleapis.com/google.protobuf.StringValue',$3)`

func operationExecutionManifest(t *testing.T, r protocolRig) string {
	t.Helper()
	var canonical bool
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_metadata_user_operation_triggers_v1(),
		jsonb_build_array(pg_get_functiondef('kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure),
		(SELECT jsonb_agg(jsonb_build_array(oid,pg_get_triggerdef(oid),tgenabled) ORDER BY tgname)
		 FROM pg_trigger WHERE tgrelid='kaname.operations'::regclass AND NOT tgisinternal AND (tgtype::int & 16)<>0))::text`).
		Scan(&canonical, &snapshot))
	require.True(t, canonical, "the signed writers' UPDATE trigger manifest remains valid")
	return snapshot
}

func operationExecutionRows(t *testing.T, r protocolRig, includeExecution bool) string {
	t.Helper()
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT coalesce(jsonb_agg(jsonb_build_array(o.xmin::text,
		CASE WHEN $1 THEN to_jsonb(o) ELSE to_jsonb(o)-ARRAY['execution_due_at','execution_token',
		'execution_started_at','execution_effect','execution_review','execution_instance','execution_epoch'] END) ORDER BY id),'[]')::text
		FROM ONLY kaname.operations o`, includeExecution).Scan(&snapshot))
	return snapshot
}

func operationExecutionRequireUntracked(t *testing.T, r protocolRig, id string) {
	t.Helper()
	var untracked bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT execution_due_at IS NULL AND execution_token IS NULL
		AND execution_started_at IS NULL AND execution_effect IS NULL AND execution_review IS NULL
		AND execution_instance IS NULL AND execution_epoch IS NULL
		FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&untracked))
	require.True(t, untracked, "operation %s has no execution evidence", id)
}

func operationExecutionInsertActive(t *testing.T, r protocolRig, id string) {
	t.Helper()
	var due, atStart, atReturn, created time.Time
	require.NoError(t, r.runtime.QueryRow(r.ctx, operationExecutionInsert+
		` RETURNING execution_due_at,statement_timestamp(),clock_timestamp(),created_at`,
		id, false, []byte("synthetic metadata")).Scan(&due, &atStart, &atReturn, &created))
	require.False(t, due.Before(atStart.Add(120*time.Second)))
	require.False(t, due.After(atReturn.Add(120*time.Second)))
	require.Greater(t, due.Sub(created), 24*time.Hour, "a supplied creation time cannot determine the deadline")
	var untouched bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT NOT done AND execution_token IS NULL AND execution_started_at IS NULL
		AND execution_effect IS NULL AND execution_review IS NULL
		AND (execution_instance,execution_epoch)=(SELECT operation_instance,operation_epoch
			FROM ONLY kaname.delivery_protocol WHERE singleton AND operation_instance=
			(SELECT instance_id FROM kaname.operation_execution_instance))
		FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&untouched))
	require.True(t, untouched, "admission sets the deadline and identity before the first claim")
}

func operationExecutionCatalog(t *testing.T, r protocolRig, outsider string) {
	t.Helper()
	var columns []string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT array_agg(attname::text||' '||format_type(atttypid,atttypmod) ORDER BY attnum)
		FROM pg_attribute WHERE attrelid='kaname.operations'::regclass AND NOT attisdropped AND left(attname,10)='execution_'`).Scan(&columns))
	require.Equal(t, []string{"execution_due_at timestamp with time zone", "execution_token uuid",
		"execution_started_at timestamp with time zone", "execution_effect text", "execution_review text",
		"execution_instance uuid", "execution_epoch uuid"}, columns)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT array_agg(attname::text||' '||format_type(atttypid,atttypmod) ORDER BY attrelid::regclass::text,attnum)
		FROM pg_attribute WHERE NOT attisdropped AND
		((attrelid='kaname.delivery_protocol'::regclass AND attname IN ('operation_instance','operation_epoch','operation_attachment','operation_seal','operation_timeline','operation_approved_epoch'))
		OR (attrelid='kaname.operation_admissions'::regclass AND attname='mirror_generation'))`).Scan(&columns))
	require.Equal(t, []string{"operation_instance uuid", "operation_epoch uuid", "operation_attachment text", "operation_seal uuid", "operation_timeline text", "operation_approved_epoch uuid", "mirror_generation uuid"}, columns)
	var owner, procedure, trigger, constraint, index, attrs bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT c.relowner=n.nspowner AND c.relowner=current_user::regrole
		 AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) a WHERE a.grantee=0)
		 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.oid='kaname.operations'::regclass),
		(SELECT p.proowner=current_user::regrole AND p.prorettype='trigger'::regtype AND NOT p.prosecdef
		 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		 AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
		 FROM pg_proc p WHERE p.oid='kaname.initialize_operation_execution()'::regprocedure),
		(SELECT tgtype=7 AND tgenabled='A' AND tgfoid='kaname.initialize_operation_execution()'::regprocedure
		 FROM pg_trigger WHERE tgrelid='kaname.operations'::regclass AND tgname='operation_execution_admission'),
		(SELECT convalidated AND contype='c' FROM pg_constraint
		 WHERE conrelid='kaname.operations'::regclass AND conname='operation_execution_state'),
		(SELECT i.indisvalid AND i.indisready AND c.relowner=current_user::regrole
		 AND pg_get_indexdef(i.indexrelid) LIKE '%USING btree (execution_due_at NULLS FIRST, id)%'
		 AND pg_get_expr(i.indpred,i.indrelid)='((NOT done) AND (execution_review IS NULL))'
		 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.oid='kaname.operations_pending_execution'::regclass),
		(SELECT bool_and(NOT attnotnull AND NOT atthasdef AND attacl IS NULL
		 AND (attname<>'execution_token' OR attstattarget=0)) FROM pg_attribute
		 WHERE attrelid='kaname.operations'::regclass AND NOT attisdropped AND left(attname,10)='execution_')`).
		Scan(&owner, &procedure, &trigger, &constraint, &index, &attrs))
	require.True(t, owner, "operations table owner and PUBLIC ACL")
	require.True(t, procedure, "private invoker function owned by the migrator")
	require.True(t, trigger, "an always-enabled BEFORE INSERT row trigger")
	require.True(t, constraint, "execution state check is installed and validated")
	require.True(t, index, "pending operation index covers legacy and new rows")
	require.True(t, attrs, "optional columns have no defaults or grants and the UUID has no statistics")
	var outsiderDenied bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_schema_privilege($1,'kaname','USAGE')
		AND NOT has_table_privilege($1,'kaname.operations','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
		AND NOT has_any_column_privilege($1,'kaname.operations','INSERT,UPDATE')
		AND NOT has_function_privilege($1,'kaname.initialize_operation_execution()','EXECUTE')`, outsider).Scan(&outsiderDenied))
	require.True(t, outsiderDenied)
}

func operationExecutionRejectSuppliedState(t *testing.T, r protocolRig) {
	t.Helper()
	for _, field := range []struct{ name, value string }{
		{"execution_due_at", "clock_timestamp()+interval '1 minute'"},
		{"execution_token", "'0bc0209f-7fe3-4cd4-8ab8-a617e245ac01'"},
		{"execution_started_at", "clock_timestamp()"},
		{"execution_effect", "'applied'"},
		{"execution_review", "'legacy'"},
		{"execution_instance", "gen_random_uuid()"},
		{"execution_epoch", "gen_random_uuid()"},
	} {
		_, err := r.runtime.Exec(r.ctx, `INSERT INTO kaname.operations(id,description,`+field.name+
			`) VALUES ('forged-operation','forged operation',`+field.value+`)`)
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "42501"), "operation execution must begin with admission", field.name)
	}
}

func operationExecutionRequireIntegrity(t *testing.T, r protocolRig, id string) {
	t.Helper()
	for _, test := range []struct{ name, update string }{
		{"infinite deadline", `execution_due_at='infinity'`},
		{"missing instance", `execution_instance=NULL`},
		{"missing epoch", `execution_epoch=NULL`},
		{"zero instance", `execution_instance='00000000-0000-0000-0000-000000000000'`},
		{"zero epoch", `execution_epoch='00000000-0000-0000-0000-000000000000'`},
		{"bad review", `execution_review='unknown outcome'`},
		{"start without UUID", `execution_started_at=execution_due_at-interval '1 minute'`},
		{"effect without UUID", `execution_effect='applied'`},
		{"UUID without start", `execution_token=gen_random_uuid()`},
		{"zero UUID", `execution_token='00000000-0000-0000-0000-000000000000',execution_started_at=execution_due_at-interval '1 minute'`},
		{"infinite start", `execution_token=gen_random_uuid(),execution_started_at='-infinity'`},
		{"deadline absent", `execution_token=gen_random_uuid(),execution_started_at=clock_timestamp(),execution_due_at=NULL`},
		{"deadline at start", `execution_token=gen_random_uuid(),execution_started_at=execution_due_at`},
		{"deadline too far", `execution_token=gen_random_uuid(),execution_started_at=execution_due_at-interval '271 seconds'`},
		{"bad effect", `execution_token=gen_random_uuid(),execution_started_at=execution_due_at-interval '1 minute',execution_effect='failed'`},
	} {
		_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.operations SET `+test.update+` WHERE id=$1`, id)
		require.Equal(t, "operation_execution_state", bindingVerificationSQLState(t, err, "23514").ConstraintName, test.name)
	}
}

func operationExecutionLogicalSchema(t *testing.T, r protocolRig) []activeActiveUpgradeSchemaEntry {
	t.Helper()
	// DROP and ADD give these columns new physical attnums. Compare every
	// other attribute, including defaults, nullability and ACL. The order of
	// the live columns is checked separately by operationExecutionCatalog.
	return activeActiveUpgradeSchemaWithReaddedColumns(t, r, []string{
		"column kaname.operations.execution_due_at", "column kaname.operations.execution_token",
		"column kaname.operations.execution_started_at", "column kaname.operations.execution_effect",
		"column kaname.operations.execution_review", "column kaname.operations.execution_instance",
		"column kaname.operations.execution_epoch", "column kaname.operation_admissions.mirror_generation",
		"column kaname.delivery_protocol.operation_instance", "column kaname.delivery_protocol.operation_epoch",
		"column kaname.delivery_protocol.operation_attachment", "column kaname.delivery_protocol.operation_seal",
		"column kaname.delivery_protocol.operation_timeline", "column kaname.delivery_protocol.operation_approved_epoch",
	})
}

func TestOperationExecutionMigrationRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and isolated databases")
	}
	stage, previous := historicalMigrationStage(t, "_operation_execution.sql")
	require.EqualValues(t, 20261228044323, previous)
	require.EqualValues(t, 20261228044326, stage.version)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var pgVersion int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	migrator := activeActiveUpgradeCreateLogin(t, ctx, control, "execution_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "execution_app")
	outsider := activeActiveUpgradeCreateLogin(t, ctx, control, "execution_other")

	open := func(t *testing.T, version int64) (protocolRig, *goose.Provider) {
		t.Helper()
		r, provider := activeActiveUpgradeDatabase(t, ctx, control, migrator, runtime, stage)
		_, err := provider.UpTo(ctx, version)
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `GRANT SELECT (version_id,is_applied) ON TABLE public.goose_db_version TO `+pgx.Identifier{r.role}.Sanitize())
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `GRANT USAGE ON SCHEMA kaname TO `+pgx.Identifier{outsider.name}.Sanitize())
		require.NoError(t, err)
		if version == previous {
			_, err = r.admin.Exec(ctx, `ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT EXECUTE ON FUNCTIONS TO `+
				pgx.Identifier{outsider.name}.Sanitize()+` WITH GRANT OPTION`)
			require.NoError(t, err)
		}
		return r, provider
	}

	t.Run("fresh-and-populated", func(t *testing.T) {
		r, upgrade := open(t, previous)
		fresh, install := open(t, stage.version)
		other := userUnblockUpgradeSeat(t, r, outsider)
		legacy := userUnblockUpgradeSeat(t, r, runtime)
		oldSchema, newSchema := historicalReadinessPair(t, stage, previous)
		readVersion := schemaguard.PgxVersionReader(r.runtime)
		oldReady, newReady := oldSchema.Check(readVersion), newSchema.Check(readVersion)
		checkReadiness := func(upgraded bool) {
			t.Helper()
			if upgraded {
				require.ErrorContains(t, oldReady(ctx), "20261228044326")
			} else {
				require.NoError(t, oldReady(ctx))
			}
			require.NoError(t, newReady(ctx))
		}
		advance := func() {
			t.Helper()
			applied, err := upgrade.UpTo(ctx, stage.version)
			require.NoError(t, err)
			activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
			checkReadiness(true)
		}

		userUnblockUpgradeLedger(t, fresh, install, stage.version)
		require.NoError(t, newSchema.Check(schemaguard.PgxVersionReader(fresh.runtime))(ctx))
		requireReviewPending(t, fresh, true)
		_, err = fresh.runtime.Exec(ctx, operationExecutionInsert, "fresh-before-approval", false, []byte("pending"))
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation admission is not active")
		// Freshness is known to this test through NewEmptyDB. The migration
		// itself has no such evidence, even on an empty database.
		for _, assignment := range []string{
			"response_review_pending=false",
			"response_review_pending=false, operation_approved_epoch=operation_epoch",
			"response_review_pending=false, operation_attachment=repeat('a',64)",
			"response_review_pending=false, operation_attachment=repeat('a',64), operation_approved_epoch=gen_random_uuid()",
			"operation_approved_epoch=operation_epoch",
		} {
			_, err = fresh.admin.Exec(ctx, "UPDATE ONLY kaname.delivery_protocol SET "+assignment+" WHERE singleton")
			require.ErrorContains(t, bindingVerificationSQLState(t, err, "23514"), "operation_authority_nonzero")
			requireReviewPending(t, fresh, true)
		}
		activation, err := fresh.admin.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
			SET response_review_pending=false, operation_attachment=repeat('a',64), operation_approved_epoch=operation_epoch
			WHERE singleton AND leased AND NOT pending
				AND response_review_pending AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
				AND NOT EXISTS (SELECT FROM ONLY kaname.operations)`)
		require.NoError(t, err)
		require.EqualValues(t, 1, activation.RowsAffected())
		requireReviewPending(t, fresh, false)
		operationExecutionCatalog(t, fresh, outsider.name)
		freshSchema := activeActiveUpgradeSchema(t, fresh)
		operationExecutionInsertActive(t, fresh, "fresh-pending")
		_, err = fresh.runtime.Exec(ctx, operationExecutionInsert, "fresh-terminal", true, []byte("terminal metadata"))
		require.NoError(t, err)
		operationExecutionRequireUntracked(t, fresh, "fresh-terminal")

		checkReadiness(false)
		requireReviewPending(t, r, false)
		before := activeActiveUpgradeSchema(t, r)
		beforeLedger := userUnblockUpgradeLedger(t, r, upgrade, previous)
		manifest := operationExecutionManifest(t, r)
		delivery := deliveryProtocolRead(t, ctx, r.admin)
		require.True(t, delivery.leased && !delivery.pending)
		var oldApproval string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT xmin::text FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&oldApproval))
		_, err = legacy.Exec(ctx, operationExecutionInsert, "before-up", false, []byte("historical pending metadata"))
		require.NoError(t, err)
		beforeRows := operationExecutionRows(t, r, false)

		advance()
		activeActiveUpgradeEqualSchema(t, freshSchema, activeActiveUpgradeSchema(t, r))
		operationExecutionCatalog(t, r, outsider.name)
		installedManifest := operationExecutionManifest(t, r)
		require.NotEqual(t, manifest, installedManifest)
		require.Contains(t, installedManifest, "operation_execution_terminal")
		require.NotContains(t, manifest, "operation_execution_terminal")
		require.Equal(t, beforeRows, operationExecutionRows(t, r, false), "Up preserves the historical row and xmin")
		operationExecutionRequireUntracked(t, r, "before-up")
		requireReviewPending(t, r, true)
		require.Equal(t, delivery, deliveryProtocolRead(t, ctx, r.admin))
		operationExecutionRejectSuppliedState(t, r)
		_, err = other.Exec(ctx, operationExecutionInsert, "outsider", false, []byte("outsider metadata"))
		bindingVerificationSQLState(t, err, "42501")
		_, err = other.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_review='legacy' WHERE id='before-up'`)
		bindingVerificationSQLState(t, err, "42501")

		const approve = `UPDATE ONLY kaname.delivery_protocol SET response_review_pending=false,
			operation_attachment=repeat('a',64), operation_approved_epoch=operation_epoch
			WHERE singleton AND leased AND NOT pending AND response_review_pending AND generation=$1::uuid AND xmin=$2::text::xid`
		tag, err := r.admin.Exec(ctx, approve, delivery.generation, oldApproval)
		require.NoError(t, err)
		require.Zero(t, tag.RowsAffected(), "the pre-upgrade approval cannot activate this schema")
		_, err = legacy.Exec(ctx, operationExecutionInsert, "during-handoff", false, []byte("handoff metadata"))
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation admission is not active")
		// Historical completed responses can be reviewed across this cutover.
		// A new INSERT with done=true still requires active admission.
		_, err = r.admin.Exec(ctx, operationExecutionInsert, "completed-during-handoff", true, []byte("handoff metadata"))
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation admission is not active")
		legacy.Close()

		var currentApproval string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT xmin::text FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&currentApproval))
		tx, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(tx)
		tag, err = tx.Exec(ctx, approve, delivery.generation, currentApproval)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		handoffCtx, cancelHandoff := context.WithTimeout(ctx, 5*time.Second)
		defer cancelHandoff()
		handoff := r
		handoff.ctx = handoffCtx
		requireReviewPending(t, handoff, true)
		_, err = r.runtime.Exec(handoffCtx, operationExecutionInsert, "uncommitted-approval", false, []byte("handoff metadata"))
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation admission is not active")
		require.NoError(t, tx.Commit(ctx))
		requireReviewPending(t, r, false)
		require.Equal(t, delivery, deliveryProtocolRead(t, ctx, r.admin))
		require.Equal(t, beforeRows, operationExecutionRows(t, r, false), "the refused admissions left no row")
		operationExecutionRequireUntracked(t, r, "before-up")
		operationExecutionInsertActive(t, r, "after-approval")
		operationExecutionRejectSuppliedState(t, r)
		operationExecutionRequireIntegrity(t, r, "after-approval")
		tag, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_token=gen_random_uuid(),
			execution_started_at=execution_due_at-interval '1 minute',execution_effect='applied' WHERE id='after-approval'`)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())

		upLedger := userUnblockUpgradeLedger(t, r, upgrade, stage.version)
		upRows := operationExecutionRows(t, r, true)
		_, err = upgrade.Down(ctx)
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "resolve pending operations before rollback")
		require.Equal(t, upLedger, userUnblockUpgradeLedger(t, r, upgrade, stage.version), "failed Down preserves migration history")
		require.Equal(t, upRows, operationExecutionRows(t, r, true), "failed Down preserves pending operations and their execution evidence")
		activeActiveUpgradeEqualSchema(t, freshSchema, activeActiveUpgradeSchema(t, r))
		require.Equal(t, installedManifest, operationExecutionManifest(t, r))
		requireReviewPending(t, r, false)
		checkReadiness(true)

		// The fixture knows which commands never ran and which one has an effect.
		// Settle them explicitly before asking the owner to remove the execution state.
		tag, err = r.runtime.Exec(ctx, `UPDATE ONLY kaname.operations SET done=true,
			modified_at=clock_timestamp(),error_code=CASE WHEN execution_effect IS NULL THEN 1 END
			WHERE NOT done AND id=ANY($1)`, []string{"before-up", "after-approval"})
		require.NoError(t, err)
		require.EqualValues(t, 2, tag.RowsAffected())
		settledRows := operationExecutionRows(t, r, false)
		rolledBack, err := upgrade.Down(ctx)
		require.NoError(t, err)
		require.Equal(t, stage.version, rolledBack.Source.Version)
		activeActiveUpgradeEqualSchema(t, before, activeActiveUpgradeSchema(t, r))
		require.Equal(t, beforeLedger, userUnblockUpgradeLedger(t, r, upgrade, previous))
		require.Equal(t, settledRows, operationExecutionRows(t, r, false))
		require.Equal(t, manifest, operationExecutionManifest(t, r))
		checkReadiness(false)

		advance()
		requireReviewPending(t, r, true)
		require.Equal(t, delivery, deliveryProtocolRead(t, ctx, r.admin))
		operationExecutionCatalog(t, r, outsider.name)
		activeActiveUpgradeEqualSchema(t, operationExecutionLogicalSchema(t, fresh), operationExecutionLogicalSchema(t, r))
		userUnblockUpgradeLedger(t, r, upgrade, stage.version)
		require.Equal(t, settledRows, operationExecutionRows(t, r, false))
		reinstalledManifest := operationExecutionManifest(t, r)
		require.Contains(t, reinstalledManifest, "operation_execution_terminal")
		require.NotEqual(t, manifest, reinstalledManifest)
		for _, id := range []string{"before-up", "after-approval"} {
			operationExecutionRequireUntracked(t, r, id)
		}
	})
}
