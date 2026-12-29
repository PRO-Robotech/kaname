// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/schemaguard"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const bindingVerificationTrigger = "kaname.authority_binding_epoch_changed()"
const bindingVerificationLocal = "kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)"
const bindingVerificationGlobal = "kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)"
const bindingInviteConfirmationVerifier = "kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)"
const bindingVerificationGlobalCall = "FROM kaname.authority_binding_stage_rebase_publication_v2("
const bindingVerificationLocalCall = "FROM kaname.authority_binding_local_epoch_lock_v3("

func bindingVerificationMigration(t *testing.T) migrationStage {
	t.Helper()
	stage, previous := historicalMigrationStage(t, "_binding_verification_delta.sql")
	require.Equal(t, bindingVerificationPrevious, previous)
	require.Equal(t, bindingVerificationVersion, stage.version)
	return stage
}

func bindingVerificationMigrate(t *testing.T, ctx context.Context, provider *goose.Provider, up bool) {
	t.Helper()
	if up {
		applied, err := provider.UpByOne(ctx)
		require.NoError(t, err)
		require.Equal(t, bindingVerificationVersion, applied.Source.Version)
		return
	}
	rolledBack, err := provider.Down(ctx)
	require.NoError(t, err)
	require.Equal(t, bindingVerificationVersion, rolledBack.Source.Version)
}

func bindingVerificationSQLState(t *testing.T, err error, want string) *pgconn.PgError {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, want, pgErr.Code)
	return pgErr
}

// Fingerprint row versions as well as values. An upgrade may not silently
// recreate a lease, a generation, or an older durable witness.
func bindingVerificationPreserved(t *testing.T, r protocolRig, claim seed.BindingClaim) string {
	t.Helper()
	var fingerprint string
	var leased bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT md5(jsonb_build_array(
		(SELECT jsonb_agg(jsonb_build_array(e.xmin::text,to_jsonb(e)) ORDER BY e.scope)
		 FROM ONLY kaname.authority_binding_epoch e),
		(SELECT jsonb_agg(jsonb_build_array(o.xmin::text,to_jsonb(o))) FROM ONLY kaname_reconcile.binding_ordinary_root_epoch o),
		(SELECT jsonb_agg(jsonb_build_array(d.xmin::text,to_jsonb(d)) ORDER BY d.slot)
		 FROM ONLY kaname_reconcile.binding_registration_delta d),
		(SELECT jsonb_agg(jsonb_build_array(d.xmin::text,to_jsonb(d)) ORDER BY d.scope,d.slot)
		 FROM ONLY kaname_reconcile.binding_publication_delta d),
		(SELECT jsonb_agg(jsonb_build_array(w.xmin::text,to_jsonb(w)) ORDER BY w.binding_id)
		 FROM ONLY kaname.binding_reconcile_work w))::text),
		EXISTS(SELECT FROM ONLY kaname.binding_reconcile_work w WHERE w.binding_id=$1
		 AND w.lease_generation=$2 AND w.lease_token=$3::uuid AND w.lease_until>clock_timestamp())`,
		claim.ID, claim.Generation, claim.Token).Scan(&fingerprint, &leased))
	require.True(t, leased, "the original ID, generation and lease token are live")
	return fingerprint
}

func bindingVerificationCatalog(t *testing.T, r protocolRig, present bool) {
	t.Helper()
	var valid int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM pg_proc p
		JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE p.oid=ANY(ARRAY[to_regprocedure($1),to_regprocedure($2)])
		  AND p.proowner=n.nspowner AND p.proowner=current_user::regrole
		  AND p.prokind='f' AND p.prosecdef AND p.provolatile='v' AND NOT p.proisstrict
		  AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
		  AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=0
		              AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
		  AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee NOT IN (0,p.proowner))`,
		bindingVerificationLocal, bindingVerificationGlobal).Scan(&valid))
	if !present {
		var absent bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure($1) IS NULL AND to_regprocedure($2) IS NULL
		    AND to_regclass('kaname_reconcile.binding_verification_delta') IS NULL`,
			bindingVerificationLocal, bindingVerificationGlobal).Scan(&absent))
		require.True(t, absent)
		return
	}
	require.Equal(t, 2, valid)
	var closed bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT c.relowner=n.nspowner AND c.relowner=current_user::regrole
		AND c.relkind='r' AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity
		     OR c.relhasrules OR c.relhastriggers OR c.relispartition)
		AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
		AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
		AND NOT EXISTS(SELECT FROM pg_attribute c2 CROSS JOIN LATERAL aclexplode(c2.attacl) a
		               WHERE c2.attrelid=c.oid AND a.grantee<>c.relowner)
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE c.oid='kaname_reconcile.binding_verification_delta'::regclass`).Scan(&closed))
	require.True(t, closed)
	var columns []string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT array_agg(attname::text||' '||format_type(atttypid,atttypmod) ORDER BY attnum)
		FROM pg_attribute WHERE attrelid='kaname_reconcile.binding_verification_delta'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns))
	require.Equal(t, []string{"slot integer", "generation text", "revision bigint", "event_xid xid8", "user_id text", "account_id text"}, columns)
}

func TestBindingVerificationMigrationRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage := bindingVerificationMigration(t)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	migrator := activeActiveUpgradeCreateLogin(t, ctx, control, "verify_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "verify_app")
	outsider := activeActiveUpgradeCreateLogin(t, ctx, control, "verify_other")

	openPrevious := func() (protocolRig, *goose.Provider) {
		r, provider := activeActiveUpgradeDatabase(t, ctx, control, migrator, runtime, stage)
		_, err := provider.UpTo(ctx, bindingVerificationPrevious)
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `GRANT USAGE ON SCHEMA kaname TO `+pgx.Identifier{outsider.name}.Sanitize())
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `ALTER DEFAULT PRIVILEGES IN SCHEMA kaname_reconcile GRANT ALL ON TABLES TO `+
			pgx.Identifier{runtime.name}.Sanitize()+`, `+pgx.Identifier{outsider.name}.Sanitize())
		require.NoError(t, err)
		_, err = r.admin.Exec(ctx, `ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT EXECUTE ON FUNCTIONS TO `+
			pgx.Identifier{outsider.name}.Sanitize()+` WITH GRANT OPTION`)
		require.NoError(t, err)
		return r, provider
	}

	r, provider := openPrevious()
	// Install the source chain into a separate, unpopulated database in one
	// migration action and then configure the same real application LOGIN.
	fresh, installer := activeActiveUpgradeDatabase(t, ctx, control, migrator, runtime, stage)
	_, err = installer.UpTo(ctx, stage.version)
	require.NoError(t, err)
	_, err = fresh.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, fresh.role)
	require.NoError(t, err)
	_, err = fresh.admin.Exec(ctx, `GRANT USAGE ON SCHEMA kaname TO `+pgx.Identifier{outsider.name}.Sanitize())
	require.NoError(t, err)
	other := userUnblockUpgradeSeat(t, r, outsider)
	freshOther := userUnblockUpgradeSeat(t, fresh, outsider)

	_, r.a = kac127SeedUserAndAccount(t, ctx, r.admin, "verup")
	_, r.b = kac127SeedUserAndAccount(t, ctx, r.admin, "verpeer")
	r.bundle = semanticBundleDB(t, ctx, r.admin)
	require.NoError(t, lifecycleOwner(r).PrepareAuthorityBundle(ctx, r.bundle))
	target := seedBindingPublicationTarget(t, r, r.a, "verification_upgrade", "project")
	peer := seedMemberUser(t, ctx, r.admin, r.b, "verify-upgrade-peer")
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "verification-upgrade")
	require.NoError(t, queue.RequestBinding(ctx, target.binding, 1))

	// Ordering and applicability of old evidence are tested in the existing
	// producer suites. Populate both old formats here to detect a destructive
	// upgrade independently of whether either journal is used by this lease.
	_, err = r.admin.Exec(ctx, `INSERT INTO kaname_reconcile.binding_registration_delta
		(slot,generation,previous_revision,revision,keys)
		SELECT 1,generation,revision-1,revision,ARRAY[$1,$2,'','','']
		FROM ONLY kaname.authority_binding_epoch WHERE scope=''`, peer, r.b)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `INSERT INTO kaname_reconcile.binding_publication_delta
		(scope,slot,generation,revision,event_xid,binding_id,group_ids,effective_group_ids)
		SELECT '',1,generation,revision,pg_current_xact_id(),$1,ARRAY[]::text[],ARRAY[]::text[]
		FROM ONLY kaname.authority_binding_epoch WHERE scope=''`, target.binding)
	require.NoError(t, err)

	runtimeAccess := func(t *testing.T, login bindingVerificationReader, exists bool) {
		t.Helper()
		var canUsePrivate bool
		require.NoError(t, login.QueryRow(ctx, `SELECT has_schema_privilege(current_user,'kaname_reconcile','USAGE')`).Scan(&canUsePrivate))
		require.False(t, canUsePrivate)
		var answer any
		err := login.QueryRow(ctx, `SELECT * FROM kaname.authority_binding_local_epoch_lock_v3(
			ARRAY['control']::text[],'{}'::jsonb,1::bigint,NULL::uuid,100000,4096)`).Scan(&answer)
		if exists {
			bindingVerificationSQLState(t, err, "42501")
		} else {
			bindingVerificationSQLState(t, err, "42883")
		}
		err = login.QueryRow(ctx, `SELECT * FROM kaname.authority_binding_stage_rebase_publication_v2(
			'control',ARRAY['control']::text[],'{}'::jsonb,1::bigint,NULL::uuid,100000,4096)`).Scan(&answer)
		if exists {
			bindingVerificationSQLState(t, err, "42501")
			err = login.QueryRow(ctx, `SELECT count(*) FROM kaname_reconcile.binding_verification_delta`).Scan(&answer)
			bindingVerificationSQLState(t, err, "42501")
		} else {
			bindingVerificationSQLState(t, err, "42883")
		}
	}

	beforeSchema := activeActiveUpgradeSchema(t, r)
	freshSchema := activeActiveUpgradeSchema(t, fresh)
	beforeLedger := userUnblockUpgradeLedger(t, r, provider, bindingVerificationPrevious)
	old, published := historicalReadinessPair(t, stage, bindingVerificationPrevious)
	oldReadiness := old.Check(schemaguard.PgxVersionReader(r.admin))
	newReadiness := published.Check(schemaguard.PgxVersionReader(r.admin))
	userUnblockUpgradeLedger(t, fresh, installer, bindingVerificationVersion)
	bindingVerificationCatalog(t, fresh, true)
	runtimeAccess(t, fresh.runtime, true)
	runtimeAccess(t, freshOther, true)
	require.Zero(t, bindingVerificationHistoryImage(t, ctx, fresh.admin).count)

	// Keep the active lease for the round trip. The separate clean database
	// and the initial catalog/ledger reads are already complete.
	claim, err := queue.ClaimBinding(ctx, 2*time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, claim.ID)
	before := bindingVerificationPreserved(t, r, claim)

	check := func(t *testing.T, upgraded bool) {
		t.Helper()
		bindingVerificationCatalog(t, r, upgraded)
		runtimeAccess(t, r.runtime, upgraded)
		runtimeAccess(t, other, upgraded)
		if upgraded {
			require.ErrorContains(t, oldReadiness(ctx), "20261228044256")
		} else {
			require.NoError(t, oldReadiness(ctx))
		}
		require.NoError(t, newReadiness(ctx))
		require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
	}
	// The initial schema and ledger were read above. Only a migration
	// justifies another full catalog and history scan of this database.
	checkTransition := func(t *testing.T, upgraded bool) string {
		t.Helper()
		version, schema := bindingVerificationPrevious, beforeSchema
		if upgraded {
			version, schema = bindingVerificationVersion, freshSchema
		}
		activeActiveUpgradeEqualSchema(t, schema, activeActiveUpgradeSchema(t, r))
		ledger := userUnblockUpgradeLedger(t, r, provider, version)
		check(t, upgraded)
		return ledger
	}
	check(t, false)
	bindingVerificationMigrate(t, ctx, provider, true)
	checkTransition(t, true)
	require.Zero(t, bindingVerificationHistoryImage(t, ctx, r.admin).count)
	tag, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp() WHERE id=$1`, peer)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.Equal(t, 1, bindingVerificationHistoryImage(t, ctx, r.admin).count)
	before = bindingVerificationPreserved(t, r, claim)
	bindingVerificationMigrate(t, ctx, provider, false)
	downgradedLedger := checkTransition(t, false)
	require.Equal(t, beforeLedger, downgradedLedger)
	bindingVerificationMigrate(t, ctx, provider, true)
	checkTransition(t, true)
	require.Zero(t, bindingVerificationHistoryImage(t, ctx, r.admin).count, "reinstall must not invent evidence for the older revisions")
	t.Log("clean install, populated Up, Down and repeat Up preserved the old journals and active lease")
}

func TestBindingVerificationMigrationDrift(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage := bindingVerificationMigration(t)
	r := writerProtocolRig(t, migrationStage{source: stage.source, version: bindingVerificationPrevious})
	provider := historicalMigrationProvider(t, r, migrationStage{source: stage.source, version: bindingVerificationPrevious})
	// The earlier migrations grant PUBLIC without revoking named default
	// EXECUTE grants. An equivalent ACL must survive both directions.
	const oldEntry = "kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer)"
	grantee := pgx.Identifier{r.role}.Sanitize()
	_, grantErr := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+oldEntry+" TO "+grantee)
	require.NoError(t, grantErr)
	changeBody := func(signature string) func(*testing.T) func() {
		return func(t *testing.T) func() {
			body := userUnblockUpgradeBody(t, r, signature)
			userUnblockUpgradeSetBody(t, r, signature, body+"\n-- changed body")
			return func() { userUnblockUpgradeSetBody(t, r, signature, body) }
		}
	}
	defer func() {
		var preserved bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM pg_proc p
			CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE p.oid=$1::regprocedure
			AND a.grantee=$2::regrole AND NOT a.is_grantable)`, oldEntry, r.role).Scan(&preserved))
		require.True(t, preserved)
	}()
	for _, tc := range []struct {
		name  string
		apply func(*testing.T) func()
	}{
		{"historical-grant-option", func(t *testing.T) func() {
			_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+oldEntry+" TO "+grantee+" WITH GRANT OPTION")
			require.NoError(t, err)
			return func() {
				_, err := r.admin.Exec(r.ctx, "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION "+oldEntry+" FROM "+grantee)
				require.NoError(t, err)
			}
		}},
		{"function-body", changeBody(bindingVerificationTrigger)},
		{"publication-producer", changeBody("kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)")},
		{"registration-producer", changeBody("kaname._authority_binding_record_registration_delta_v1()")},
		{"local-match", changeBody("kaname._authority_binding_local_epochs_match_v1(jsonb,text[],jsonb)")},
		{"registration-trigger", func(t *testing.T) func() {
			_, err := r.admin.Exec(r.ctx, "ALTER TABLE ONLY kaname.authority_binding_epoch DISABLE TRIGGER binding_registration_delta")
			require.NoError(t, err)
			return func() {
				_, err := r.admin.Exec(r.ctx, "ALTER TABLE ONLY kaname.authority_binding_epoch ENABLE TRIGGER binding_registration_delta")
				require.NoError(t, err)
			}
		}},
		{"function-security", func(t *testing.T) func() {
			_, err := r.admin.Exec(r.ctx, "ALTER FUNCTION "+bindingVerificationTrigger+" SECURITY INVOKER")
			require.NoError(t, err)
			return func() {
				_, err = r.admin.Exec(r.ctx, "ALTER FUNCTION "+bindingVerificationTrigger+" SECURITY DEFINER")
				require.NoError(t, err)
			}
		}},
		{"legacy-stage-function", func(t *testing.T) func() {
			const old = "kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer)"
			body := userUnblockUpgradeBody(t, r, old)
			userUnblockUpgradeSetBody(t, r, old, body+"\n-- changed body")
			return func() { userUnblockUpgradeSetBody(t, r, old, body) }
		}},
		{"follow-on-helper", func(t *testing.T) func() {
			const helper = "kaname._authority_binding_follow_on_commit_v1()"
			body := userUnblockUpgradeBody(t, r, helper)
			userUnblockUpgradeSetBody(t, r, helper, body+"\n-- changed body")
			return func() { userUnblockUpgradeSetBody(t, r, helper, body) }
		}},
		{"ordinary-root-trigger", func(t *testing.T) func() {
			_, err := r.admin.Exec(r.ctx, `ALTER TABLE ONLY kaname.authority_binding_epoch DISABLE TRIGGER binding_ordinary_root_update`)
			require.NoError(t, err)
			return func() {
				_, err = r.admin.Exec(r.ctx, `ALTER TABLE ONLY kaname.authority_binding_epoch ENABLE ALWAYS TRIGGER binding_ordinary_root_update`)
				require.NoError(t, err)
			}
		}},
		{"trigger-disabled", func(t *testing.T) func() {
			_, err := r.admin.Exec(r.ctx, `ALTER TABLE ONLY kaname.users DISABLE TRIGGER binding_epoch_update`)
			require.NoError(t, err)
			return func() {
				_, err = r.admin.Exec(r.ctx, `ALTER TABLE ONLY kaname.users ENABLE TRIGGER binding_epoch_update`)
				require.NoError(t, err)
			}
		}},
		{"trigger-rebound", func(t *testing.T) func() {
			var ddl string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger
				WHERE tgrelid='kaname.users'::regclass AND tgname='binding_epoch_update'`).Scan(&ddl))
			prefix, oldCall, ok := strings.Cut(ddl, " EXECUTE FUNCTION ")
			require.True(t, ok)
			require.True(t, strings.HasSuffix(oldCall, "authority_binding_epoch_changed()"))
			_, err := r.admin.Exec(r.ctx, `CREATE FUNCTION kaname.binding_verification_drift_probe() RETURNS trigger
			    LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
			    DROP TRIGGER binding_epoch_update ON kaname.users; `+
				prefix+" EXECUTE FUNCTION kaname.binding_verification_drift_probe()")
			require.NoError(t, err)
			return func() {
				_, err = r.admin.Exec(r.ctx, `DROP TRIGGER binding_epoch_update ON kaname.users; `+ddl+
					`; DROP FUNCTION kaname.binding_verification_drift_probe()`)
				require.NoError(t, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, up := range []bool{true, false} {
				direction, version := "up", bindingVerificationPrevious
				if !up {
					direction, version = "down", bindingVerificationVersion
				}
				require.True(t, t.Run(direction, func(t *testing.T) {
					restore := tc.apply(t)
					defer restore()
					before := activeActiveUpgradeSchema(t, r)
					history := userUnblockUpgradeLedger(t, r, provider, version)
					var err error
					if up {
						_, err = provider.UpByOne(r.ctx)
					} else {
						_, err = provider.Down(r.ctx)
					}
					bindingVerificationSQLState(t, err, "55000")
					require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, version))
					activeActiveUpgradeEqualSchema(t, before, activeActiveUpgradeSchema(t, r))
					t.Logf("expected %s refusal SQLSTATE 55000; database version and catalog preserved", direction)
				}))
				bindingVerificationMigrate(t, r.ctx, provider, up)
			}
		})
	}
	bindingVerificationMigrate(t, r.ctx, provider, true)
	for _, routine := range []struct{ name, signature string }{
		{"publication-v2", bindingVerificationGlobal},
		{"local-v3", bindingVerificationLocal},
	} {
		t.Run(routine.name+"/down", func(t *testing.T) {
			original := userUnblockUpgradeBody(t, r, routine.signature)
			userUnblockUpgradeSetBody(t, r, routine.signature, original+"\n-- changed body")
			defer userUnblockUpgradeSetBody(t, r, routine.signature, original)
			before := activeActiveUpgradeSchema(t, r)
			history := userUnblockUpgradeLedger(t, r, provider, stage.version)
			_, err := provider.Down(r.ctx)
			bindingVerificationSQLState(t, err, "55000")
			require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, stage.version))
			activeActiveUpgradeEqualSchema(t, before, activeActiveUpgradeSchema(t, r))
			t.Log("expected Down refusal SQLSTATE 55000; database version and catalog preserved")
		})
	}
	for _, tc := range []struct{ name, alter, restore string }{
		{
			"extra-execute-grant",
			"GRANT EXECUTE ON FUNCTION " + bindingVerificationGlobal + " TO " + pgx.Identifier{r.role}.Sanitize() + " WITH GRANT OPTION",
			"REVOKE EXECUTE ON FUNCTION " + bindingVerificationGlobal + " FROM " + pgx.Identifier{r.role}.Sanitize(),
		},
		{
			"strict-local-function",
			"ALTER FUNCTION " + bindingVerificationLocal + " STRICT",
			"ALTER FUNCTION " + bindingVerificationLocal + " CALLED ON NULL INPUT",
		},
	} {
		t.Run(tc.name+"/down", func(t *testing.T) {
			_, err := r.admin.Exec(r.ctx, tc.alter)
			require.NoError(t, err)
			defer func() {
				_, restoreErr := r.admin.Exec(r.ctx, tc.restore)
				require.NoError(t, restoreErr)
			}()
			before := activeActiveUpgradeSchema(t, r)
			history := userUnblockUpgradeLedger(t, r, provider, stage.version)
			_, err = provider.Down(r.ctx)
			bindingVerificationSQLState(t, err, "55000")
			require.Equal(t, history, userUnblockUpgradeLedger(t, r, provider, stage.version))
			activeActiveUpgradeEqualSchema(t, before, activeActiveUpgradeSchema(t, r))
			t.Log("expected Down refusal SQLSTATE 55000; database version and catalog preserved")
		})
	}
	bindingVerificationMigrate(t, r.ctx, provider, false)
}

type bindingVerificationMigrationTrace struct {
	*stageQueryBarrier
	legacy       bool
	legacyResult error
	localNew     atomic.Int32
	globalOld    atomic.Int32
	globalNew    atomic.Int32
	globalV3     atomic.Int32
	globalV4     atomic.Int32
	missing      atomic.Int32
}

func (trace *bindingVerificationMigrationTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, bindingVerificationLocalCall):
		trace.localNew.Add(1)
	case strings.Contains(q.SQL, creationRebaseCall):
		trace.globalV3.Add(1)
	case strings.Contains(q.SQL, inviteRebaseCall):
		trace.globalV4.Add(1)
	case strings.Contains(q.SQL, bindingVerificationGlobalCall):
		trace.globalNew.Add(1)
		if trace.legacy && trace.globalNew.Load() == 1 {
			trace.legacyResult = bindingVerificationTryLegacyRebase(ctx, conn, q.Args)
		}
	case strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_rebase_publication_v1("):
		trace.globalOld.Add(1)
	}
	return trace.stageQueryBarrier.TraceQueryStart(ctx, conn, q)
}

func (trace *bindingVerificationMigrationTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	var err *pgconn.PgError
	if errors.As(q.Err, &err) && err.Code == "42883" && err.Position > 0 && err.Where == "" && err.InternalQuery == "" {
		trace.missing.Add(1)
	}
}

// Issue the old wire entry at the exact point at which a legacy client
// with the same verified snapshot and signed transaction would issue it.
func bindingVerificationTryLegacyRebase(ctx context.Context, conn *pgx.Conn, args []any) error {
	if _, err := conn.Exec(ctx, "SAVEPOINT verification_legacy_entry"); err != nil {
		return err
	}
	_, result := conn.Exec(ctx, `SELECT * FROM kaname.authority_binding_stage_rebase_publication_v1(
		$1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`, args...)
	if _, err := conn.Exec(ctx, "ROLLBACK TO SAVEPOINT verification_legacy_entry"); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, "RELEASE SAVEPOINT verification_legacy_entry"); err != nil {
		return err
	}
	return result
}

type bindingVerificationSweep struct {
	trace  *bindingVerificationMigrationTrace
	result <-chan error
	cancel context.CancelFunc
}

func startBindingVerificationSweep(t *testing.T, r protocolRig, claim seed.BindingClaim, full, legacy bool, barrier string) bindingVerificationSweep {
	t.Helper()
	marker := barrier
	if marker == "" {
		marker = "binding verification inert trace marker"
	}
	trace := &bindingVerificationMigrationTrace{stageQueryBarrier: stageBarrier(t, marker), legacy: legacy}
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	var run func(context.Context) error
	if full {
		engine := bindingAccountDeltaFullEngine(t, r, trace)
		run = func(ctx context.Context) error { return engine.SweepBinding(ctx, claim.ID) }
	} else {
		engine := bindingStageEngine(t, r, trace)
		run = func(ctx context.Context) error { return engine.SweepBinding(ctx, claim.ID) }
	}
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		result <- run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	if barrier != "" {
		select {
		case <-trace.reached:
		case err := <-result:
			t.Fatalf("binding sweep ended before the SQL barrier: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	return bindingVerificationSweep{trace: trace, result: result, cancel: cancel}
}

func finishBindingVerificationClaim(t *testing.T, f bindingLocalEpochFixture, q *kanamepg.BindingWorkQueue, claim seed.BindingClaim) {
	t.Helper()
	var applied, requested int64
	require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT applied_generation,requested
		FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 AND lease_token=$2::uuid`,
		claim.ID, claim.Token).Scan(&applied, &requested))
	require.Equal(t, claim.Generation, applied)
	require.Equal(t, claim.Generation, requested)
	f.checkGroup(t, f.own, true)
	f.checkGroup(t, f.foreign, false)
	ack, err := q.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
	ack, err = q.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.False(t, ack)
}

func TestBindingVerificationMigrationLiveConsumer(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage := bindingVerificationMigration(t)
	for _, profile := range []string{"gen1", "full"} {
		t.Run(profile, func(t *testing.T) {
			full := profile == "full"
			var f bindingLocalEpochFixture
			if full {
				r := writerProtocolRig(t, stage)
				f.own = stageSeedGroups(t, r, r.a, 1, "verification-full-own")[0]
				f.foreign = stageSeedGroups(t, r, r.b, 1, "verification-full-foreign")[0]
				f.id = stageBinding(t, r, r.a, false)
				repo, _ := fullContractActivate(t, r)
				participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, repo, r.bundle)
				require.NoError(t, err)
				f.store = kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
				f.sevenCRUDPublicWorld = sevenCRUDPublicWorld{r: r, ctx: r.ctx}
			} else {
				f = bindingLocalEpochFixtureAt(t, []migrationStage{stage}, false)
			}
			provider := historicalMigrationProvider(t, f.r, stage)
			claimTarget := func(t *testing.T) (*kanamepg.BindingWorkQueue, seed.BindingClaim) {
				t.Helper()
				queue := kanamepg.NewBindingWorkQueue(f.r.runtime, "verification-live-consumer")
				var requested int64
				require.NoError(t, f.r.runtime.QueryRow(f.r.ctx,
					`SELECT coalesce((SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1),0)`, f.id).Scan(&requested))
				require.NoError(t, queue.RequestBinding(f.r.ctx, f.id, requested+1))
				claim, err := claimDeltaTarget(t, f.r, queue, f.id, time.Minute)
				require.NoError(t, err)
				require.Equal(t, f.id, claim.ID)
				return queue, claim
			}
			confirm := func(t *testing.T, peer humansession.ConfirmVerificationInput) {
				t.Helper()
				marks := bindingVerificationHistoryImage(t, f.r.ctx, f.r.admin)
				shared, ordinary := f.revisions(t)
				confirmVerificationPeer(t, f, peer)
				currentShared, currentOrdinary := f.revisions(t)
				require.Equal(t, shared+1, currentShared)
				require.Equal(t, ordinary+1, currentOrdinary)
				require.Equal(t, marks.count+1, bindingVerificationHistoryImage(t, f.r.ctx, f.r.admin).count)
			}
			entry := "SELECT kaname.authority_protocol_enter_typed_v2("
			if full {
				entry = "SELECT kaname.authority_protocol_enter_typed_v3("
			}
			if !t.Run("old-consumer", func(t *testing.T) {
				queue, claim := claimTarget(t)
				peer := verificationPeer(t, f, 31)
				sweep := startBindingVerificationSweep(t, f.r, claim, full, true, entry)
				stageAssertBeforeEntry(t, f.r, sweep.trace.stageQueryBarrier)
				confirm(t, peer)
				sweep.trace.releaseStage()
				require.NoError(t, <-sweep.result)
				legacy := bindingVerificationSQLState(t, sweep.trace.legacyResult, "40001")
				require.Contains(t, legacy.Message, "binding stage changed")
				require.EqualValues(t, 1, sweep.trace.localNew.Load())
				require.EqualValues(t, 1, sweep.trace.stages.Load())
				finishBindingVerificationClaim(t, f, queue, claim)
				t.Log("legacy entry rejected the newer witness with SQLSTATE 40001; current entry applied once")
			}) {
				return
			}
			if !t.Run("down-between-snapshot-and-write", func(t *testing.T) {
				f.r = bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(f.r.ctx))
				queue, claim := claimTarget(t)
				peer := verificationPeer(t, f, 32)
				sweep := startBindingVerificationSweep(t, f.r, claim, full, false, entry)
				stageAssertBeforeEntry(t, f.r, sweep.trace.stageQueryBarrier)
				confirm(t, peer)
				preserved := bindingVerificationPreserved(t, f.r, claim)
				bindingVerificationMigrate(t, f.r.ctx, provider, false)
				require.Equal(t, preserved, bindingVerificationPreserved(t, f.r, claim))
				bindingVerificationCatalog(t, f.r, false)
				sweep.trace.releaseStage()
				require.NoError(t, <-sweep.result)
				require.Zero(t, sweep.trace.localNew.Load())
				require.EqualValues(t, 1, sweep.trace.globalNew.Load(), "the RR stage selected v2 before the downgrade")
				require.EqualValues(t, 1, sweep.trace.missing.Load(), "the missing top-level routine invalidates exactly one snapshot")
				require.EqualValues(t, 1, sweep.trace.globalOld.Load())
				require.EqualValues(t, 2, sweep.trace.stages.Load(), "use a fresh strict snapshot for the same lease")
				finishBindingVerificationClaim(t, f, queue, claim)
				bindingVerificationMigrate(t, f.r.ctx, provider, true)
				t.Log("Down preserved the lease and old evidence; refreshed one snapshot and applied its original generation")
			}) {
				return
			}
			t.Run("migration-waits-for-signed-transaction", func(t *testing.T) {
				f.r = bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(f.r.ctx))
				queue, claim := claimTarget(t)
				sweep := startBindingVerificationSweep(t, f.r, claim, full, false, bindingVerificationLocalCall)
				preserved := bindingVerificationPreserved(t, f.r, claim)
				migrationCtx, cancel := context.WithTimeout(f.r.ctx, 10*time.Second)
				defer cancel()
				down := make(chan error, 1)
				go func() {
					defer close(down)
					_, err := provider.Down(migrationCtx)
					down <- err
				}()
				defer func() { cancel(); <-down }()
				require.Eventually(t, func() bool {
					var blocked bool
					err := f.r.admin.QueryRow(migrationCtx, `SELECT EXISTS(SELECT FROM pg_locks l
						WHERE locktype='advisory' AND NOT granted
						  AND $1::integer=ANY(pg_blocking_pids(l.pid)))`, int32(sweep.trace.pid.Load())).Scan(&blocked)
					return err == nil && blocked
				}, 5*time.Second, 10*time.Millisecond)
				bindingVerificationCatalog(t, f.r, true)
				require.Equal(t, preserved, bindingVerificationPreserved(t, f.r, claim))
				if full {
					sweep.cancel()
					require.Error(t, <-sweep.result)
					require.NoError(t, <-down)
					require.Equal(t, preserved, bindingVerificationPreserved(t, f.r, claim), "canceled consumer leaves its live lease unmodified")
					retry := startBindingVerificationSweep(t, f.r, claim, full, false, "")
					require.NoError(t, <-retry.result)
				} else {
					sweep.trace.releaseStage()
					require.NoError(t, <-sweep.result)
					require.NoError(t, <-down)
				}
				bindingVerificationCatalog(t, f.r, false)
				finishBindingVerificationClaim(t, f, queue, claim)
				t.Logf("Down waited for the signed %s transaction and the same lease completed", profile)
			})
		})
	}
}

func TestBindingVerificationMigrationErrors(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	checkBindingVerifierErrors(t, writerProtocolRig(t, bindingVerificationMigration(t)), bindingVerificationGlobal, "v2")
}

func TestBindingAccountCreateMigrationErrors(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, _ := historicalMigrationStage(t, "_binding_account_create_delta.sql")
	require.EqualValues(t, 20261228044317, stage.version)
	checkBindingVerifierErrors(t, writerProtocolRig(t, stage), bindingAccountCreateVerifier, "v3")
}

func TestBindingInviteConfirmationMigrationErrors(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	checkBindingVerifierErrors(t, writerProtocolRig(t), bindingInviteConfirmationVerifier, "v4")
}

func checkBindingVerifierErrors(t *testing.T, r protocolRig, signature, version string) {
	t.Helper()
	checkEntry := func(t *testing.T, trace *bindingVerificationMigrationTrace) {
		t.Helper()
		require.Zero(t, trace.missing.Load())
		require.Zero(t, trace.globalOld.Load())
		require.EqualValues(t, 1, trace.stages.Load())
		v2, v3, v4 := trace.globalNew.Load(), trace.globalV3.Load(), trace.globalV4.Load()
		require.EqualValues(t, 1, v2+v3+v4, "a verifier failure must never fall back to another entry")
		switch version {
		case "v2":
			require.EqualValues(t, 1, v2)
		case "v3":
			require.EqualValues(t, 1, v3)
		case "v4":
			require.EqualValues(t, 1, v4)
		default:
			t.Fatalf("unexpected project verifier %q", version)
		}
	}
	target := seedBindingPublicationTarget(t, r, r.a, "verification_errors", "project")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "verification-migration-errors")
	require.NoError(t, queue.RequestBinding(r.ctx, target.binding, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, claim.ID)
	baseline := bindingVerificationPreserved(t, r, claim)
	claim.Observation = &seed.BindingObservation{}
	const entry = "SELECT kaname.authority_protocol_enter_typed_v"

	if !t.Run("missing-internal-function", func(t *testing.T) {
		original := userUnblockUpgradeBody(t, r, signature)
		sweep := startBindingVerificationSweep(t, r, claim, false, false, entry)
		// The RR capability check has already accepted the original entry.
		// Change its body before the signed RC transaction enters.
		const broken = "BEGIN PERFORM kaname.binding_verification_test_missing_dependency(); END;"
		userUnblockUpgradeSetBody(t, r, signature, broken)
		defer userUnblockUpgradeSetBody(t, r, signature, original)
		require.Equal(t, broken, userUnblockUpgradeBody(t, r, signature))
		sweep.trace.releaseStage()
		failure := bindingVerificationSQLState(t, <-sweep.result, "42883")
		require.NotEmpty(t, failure.Where, "error originated inside the existing SQL routine")
		require.Contains(t, failure.Message, "binding_verification_test_missing_dependency")
		checkEntry(t, sweep.trace)
		require.Equal(t, baseline, bindingVerificationPreserved(t, r, claim))
		t.Log("preserved internal SQLSTATE 42883 without retrying the old entry")
	}) {
		return
	}

	if !t.Run("execute-revoked", func(t *testing.T) {
		sweep := startBindingVerificationSweep(t, r, claim, false, false, entry)
		_, err := r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+signature+" FROM PUBLIC")
		require.NoError(t, err)
		defer func() {
			_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+signature+" TO PUBLIC")
			require.NoError(t, err)
		}()
		var allowed bool
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`, signature).Scan(&allowed))
		require.False(t, allowed)
		sweep.trace.releaseStage()
		bindingVerificationSQLState(t, <-sweep.result, "42501")
		checkEntry(t, sweep.trace)
		require.Equal(t, baseline, bindingVerificationPreserved(t, r, claim))
		t.Log("preserved EXECUTE denial SQLSTATE 42501 without retrying the old entry")
	}) {
		return
	}

	require.Len(t, claim.Observation.Attempts, 2)
	for _, failed := range claim.Observation.Attempts {
		require.Empty(t, failed.ProjectVerifier, "a failed invocation cannot certify a reader")
	}
	claim.Observation = &seed.BindingObservation{}
	retry := startBindingVerificationSweep(t, r, claim, false, false, "")
	require.NoError(t, <-retry.result)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, version, claim.Observation.Attempts[0].ProjectVerifier)
	checkEntry(t, retry.trace)
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, claim.ID, "user:"+target.user, "v_get", "project:"+string(target.project)))
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
	var observed string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT o.attempts->-1->>'project_verifier'
		FROM kaname.binding_reconcile_observation o
		JOIN kaname.binding_reconcile_completion c USING (binding_id,generation,worker,claimed_at)
		WHERE o.binding_id=$1 AND o.generation=$2 AND o.xmin=c.xmin
		  AND o.outcome=c.outcome AND c.outcome='converged' AND NOT o.recovered
		  AND o.attempts->-1->>'path'='global' AND o.attempts->-1->'apply_phases' ? 'commit_ns'`,
		claim.ID, claim.Generation).Scan(&observed))
	require.Equal(t, version, observed)
}
