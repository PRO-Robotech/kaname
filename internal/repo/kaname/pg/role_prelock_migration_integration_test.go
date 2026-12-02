// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func historicalRolePrelockRig(t *testing.T, stage migrationStage) (protocolRig, domain.RoleID) {
	t.Helper()
	r, _ := writerProtocolRigBeforePreparation(t, stage)
	role := domain.RoleID(ids.NewID(domain.PrefixRole))
	binding := ids.NewID(domain.PrefixAccessBinding)
	owner := bindingPublicOwner(t, r)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	// Historical setup uses only columns shipped at this version. The LOGIN
	// mutation under test still uses the real current repository and writer.
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.roles(id,account_id,name,permissions,rules)
 VALUES ($1,$2,'prelock_role','["iam.account.*.get"]','[{"module":"iam","resources":["account"],"verbs":["get"]}]')`, role, r.a)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.role_rule_selectors(role_id,rule_fp,arm,object_types,match_labels,verbs_by_type)
 VALUES ($1,'prelock','anchor',ARRAY['iam.account'],'{}','{"iam.account":["get"]}')`, role)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.role_verb(role_id,object_type,verb) VALUES ($1,'iam.account','get')`, role)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.access_bindings(id,subject_type,subject_id,role_id,resource_type,resource_id,scope)
 VALUES ($1,'user',$2,$3,'account',$4,$5)`, binding, owner, role, r.a, domain.ScopeAccount)
	require.NoError(t, err)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id) VALUES ($1,'user',$2)`, binding, owner)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	return r, role
}

func rolePrelockFunctionState(t *testing.T, r protocolRig) string {
	t.Helper()
	var state string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_agg(jsonb_build_object(
  'name',p.proname,'definition',pg_get_functiondef(p.oid),'acl',p.proacl,'owner',p.proowner)
  ORDER BY p.proname)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='kaname' AND p.proname IN ('authority_role_prelock_admit_v3',
  '_authority_full_contract_storage_v3','authority_protocol_grant_runtime','authority_protocol_attestation')`).Scan(&state))
	return state
}

func rolePrelockMigrationPrivateACL(t *testing.T, r protocolRig) {
	t.Helper()
	var private bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,
  'kaname.authority_protocol_attestation()','EXECUTE')`).Scan(&private))
	require.False(t, private, "Down/Up не выдаёт LOGIN private verifier")
}

func rolePrelockMigrationWrite(t *testing.T, r protocolRig, call func(kanamerepo.Writer) error) error {
	t.Helper()
	w, err := r.repo.Writer(r.ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Rollback(r.ctx) })
	err = call(w)
	require.NoError(t, w.Rollback(r.ctx))
	return err
}

type rolePrelockMigrationStep struct {
	name, sqlState string
	rows           int64
}

type rolePrelockMigrationTrace struct {
	steps []rolePrelockMigrationStep
}

type rolePrelockMigrationTraceKey struct{}

func (*rolePrelockMigrationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	sql := strings.Join(strings.Fields(data.SQL), " ")
	var step string
	switch {
	case sql == "SELECT kaname.authority_role_prelock_admit_v3()":
		step = "admit"
	case sql == "SELECT 1 FROM kaname.catalog_resource WHERE dotted = ANY($1) AND live ORDER BY dotted FOR KEY SHARE":
		step = "catalog_lock"
	case sql == "DELETE FROM kaname.role_rule_selectors WHERE role_id = $1":
		step = "delete_selectors"
	case strings.HasPrefix(sql, "INSERT INTO kaname.role_rule_selectors ") && strings.Contains(sql, "match_access_labels"):
		step = "insert_selectors"
	case sql == "DELETE FROM kaname.role_selector_verbs_pending WHERE role_id = $1":
		step = "dequeue"
	default:
		return ctx
	}
	return context.WithValue(ctx, rolePrelockMigrationTraceKey{}, step)
}

func (tr *rolePrelockMigrationTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	name, ok := ctx.Value(rolePrelockMigrationTraceKey{}).(string)
	if !ok {
		return
	}
	step := rolePrelockMigrationStep{name: name}
	if data.Err != nil {
		var pe *pgconn.PgError
		if errors.As(data.Err, &pe) {
			step.sqlState = pe.Code
		} else {
			step.sqlState = "other"
		}
	}
	if name == "catalog_lock" || name == "delete_selectors" {
		step.rows = data.CommandTag.RowsAffected()
	}
	tr.steps = append(tr.steps, step)
}

func rolePrelockMigrationSelectors(t *testing.T, r protocolRig, role domain.RoleID) {
	t.Helper()
	var futureColumns int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM information_schema.columns
 WHERE table_schema='kaname' AND table_name='role_rule_selectors'
 AND column_name IN ('match_access_labels','container_match_access_labels')`).Scan(&futureColumns))
	require.Zero(t, futureColumns)

	snapshot := func() (string, int64) {
		t.Helper()
		var rows string
		var count int64
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.rule_fp),'[]'::jsonb)::text,count(*)
 FROM kaname.role_rule_selectors s WHERE s.role_id=$1`, string(role)).Scan(&rows, &count))
		return rows, count
	}
	before, count := snapshot()
	require.Positive(t, count, "историческую запись нужно проверять на существующих селекторах")

	tr := &rolePrelockMigrationTrace{}
	config := r.runtime.Config()
	config.ConnConfig.Tracer = tr
	pool, err := pgxpool.NewWithConfig(r.ctx, config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var effective, session string
	require.NoError(t, pool.QueryRow(r.ctx, "SELECT current_user,session_user").Scan(&effective, &session))
	require.Equal(t, r.role, effective)
	require.Equal(t, r.role, session)
	r.repo = kanamepg.New(pool, nil)

	err = rolePrelockMigrationWrite(t, r, func(w kanamerepo.Writer) error {
		return rolePrelockCall(r.ctx, w, "selectors", role)
	})
	require.ErrorContains(t, err, "sqlstate 42703")
	require.Equal(t, []rolePrelockMigrationStep{
		{name: "admit"}, {name: "catalog_lock", rows: 1}, {name: "delete_selectors", rows: count},
		{name: "insert_selectors", sqlState: "42703"},
	}, tr.steps, "допуск и замок каталога проходят до несовместимой вставки")
	after, _ := snapshot()
	require.Equal(t, before, after, "откат возвращает все исторические строки после отказа вставки")

	// Удаление селекторов выполняется тем же настоящим писателем на старой схеме.
	tr.steps = nil
	require.NoError(t, rolePrelockMigrationWrite(t, r, func(w kanamerepo.Writer) error {
		return w.RolesW().ReplaceRuleSelectors(r.ctx, role, nil)
	}))
	require.Equal(t, []rolePrelockMigrationStep{
		{name: "admit"}, {name: "delete_selectors", rows: count}, {name: "dequeue"},
	}, tr.steps)
	after, _ = snapshot()
	require.Equal(t, before, after, "откат успешной записи возвращает исходные строки")
}

func TestRolePrelockMigrationGooseRoundTripRestoresExactPreviousContract(t *testing.T) {
	current, currentRole := rolePrelockRig(t)
	require.NoError(t, rolePrelockMigrationWrite(t, current, func(w kanamerepo.Writer) error {
		return rolePrelockCall(current.ctx, w, "selectors", currentRole)
	}), "непустая запись селектора через реальный LOGIN на текущей схеме")
	stage, previous := historicalMigrationStage(t, "_role_prelock_admission_before_catalog_locks.sql")
	r, role := historicalRolePrelockRig(t, stage)
	provider := historicalMigrationProvider(t, r, stage)
	before := rolePrelockFunctionState(t, r)
	rolePrelockMigrationPrivateACL(t, r)
	restoreStagedMigrationAtCleanup(t, provider, stage.version)
	_, err := provider.Down(r.ctx)
	require.NoError(t, err, "настоящий Goose Down, не ручное исполнение его SQL")
	version, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	var absent bool
	var readiness, grants string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
  to_regprocedure('kaname.authority_role_prelock_admit_v3()') IS NULL,
  (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid='kaname._authority_full_contract_storage_v3()'::regprocedure),
  (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid='kaname.authority_protocol_grant_runtime(regrole)'::regprocedure)`).Scan(&absent, &readiness, &grants))
	require.True(t, absent)
	// Точные prosrc предыдущих 23 pins и wrapper из последних SOURCE миграций.
	require.Equal(t, "ea0aac88263eb6f0f3afa6af05274331ea1d17387259c98d3d7f7a93233c5d82", readiness)
	require.Equal(t, "7482da00ae6ff53c668825c90dec5cfbadd8446d65c94a94ef9ccfc95ef8298a", grants)
	rolePrelockMigrationPrivateACL(t, r)
	var ready bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&ready))
	require.True(t, ready, "предыдущая цепь 23 pins действительно работоспособна")
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	version, err = provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, version)
	require.Equal(t, before, rolePrelockFunctionState(t, r), "Up восстановил definition/owner/ACL всех четырёх entry функций")
	rolePrelockMigrationPrivateACL(t, r)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT kaname._authority_full_contract_storage_v3()`).Scan(&ready))
	require.True(t, ready, "текущая цепь 24 pins восстановлена")
	rolePrelockMigrationSelectors(t, r, role)
	for _, method := range []string{"module", "regrain"} {
		require.NoError(t, rolePrelockMigrationWrite(t, r, func(w kanamerepo.Writer) error {
			return rolePrelockCall(r.ctx, w, method, role)
		}), "реальный LOGIN port после Goose Up: %s", method)
	}
	r.bundle = semanticBundleDB(t, r.ctx, r.admin)
	require.NotEqual(t, current.bundle.Identity().CatalogID, r.bundle.Identity().CatalogID)
	require.NoError(t, lifecycleOwner(r).PrepareAuthorityBundle(r.ctx, r.bundle))
	full, _ := fullContractActivateBeforePublication(t, r)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
}

// Снимок включает реальный Goose ledger, authority rows и описание schema/ACL;
// отказ Down должен откатить всю попытку миграции, а не только оставить helper.
func rolePrelockMigrationSnapshot(t *testing.T, r protocolRig) string {
	t.Helper()
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_object(
  'ledger',(SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM goose_db_version v),
  'protocol',(SELECT jsonb_agg(to_jsonb(v)) FROM kaname.authority_writer_protocol v),
  'contract',(SELECT jsonb_agg(to_jsonb(v)) FROM kaname.authority_writer_contract v),
  'identity',(SELECT jsonb_agg(to_jsonb(v)) FROM kaname.authority_semantic_identity v),
  'handoff',(SELECT jsonb_agg(to_jsonb(v)) FROM kaname.authority_bundle_handoff v),
  'functions',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='kaname'),
  'relations',(SELECT jsonb_agg(jsonb_build_object('oid',c.oid,'name',c.relname,'namespace',c.relnamespace,'owner',c.relowner,'kind',c.relkind,'persistence',c.relpersistence,'acl',c.relacl,'options',c.reloptions,'rowsecurity',c.relrowsecurity,'forcerowsecurity',c.relforcerowsecurity,'partition',c.relispartition) ORDER BY c.oid) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='kaname'),
  'columns',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.attrelid,a.attnum) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='kaname'),
  'constraints',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.oid) FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace WHERE n.nspname='kaname'),
  'triggers',(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.oid) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='kaname')
 )::text`).Scan(&snapshot))
	return snapshot
}

func TestRolePrelockMigrationGooseDownRefusesActiveFullWithoutChanges(t *testing.T) {
	ctx, admin, _ := authorityTestDB(t)
	currentCatalogID := semanticBundleDB(t, ctx, admin).Identity().CatalogID
	stage, _ := historicalMigrationStage(t, "_role_prelock_admission_before_catalog_locks.sql")
	r, _ := historicalRolePrelockRig(t, stage)
	provider := historicalMigrationProvider(t, r, stage)
	r.bundle = semanticBundleDB(t, r.ctx, r.admin)
	require.NotEqual(t, currentCatalogID, r.bundle.Identity().CatalogID)
	require.NoError(t, lifecycleOwner(r).PrepareAuthorityBundle(r.ctx, r.bundle))
	full, _ := fullContractActivateBeforePublication(t, r)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
	var contract int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT required_contract FROM kaname.authority_writer_contract WHERE singleton`).Scan(&contract))
	require.Equal(t, 2, contract)
	before := rolePrelockMigrationSnapshot(t, r)
	_, err := provider.Down(r.ctx)
	var pe *pgconn.PgError
	require.ErrorAs(t, err, &pe)
	require.Equal(t, "P1036", pe.Code)
	version, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, version)
	require.Equal(t, before, rolePrelockMigrationSnapshot(t, r), "отказ не изменяет ledger, schema, ACL, function bodies и authority state")
	rolePrelockMigrationPrivateACL(t, r)
	require.NoError(t, full.ValidateFullAuthorityBundle(r.ctx, r.bundle))
}
