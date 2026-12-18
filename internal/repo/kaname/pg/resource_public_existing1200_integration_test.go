// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/migratorrun"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const (
	existing1200StockAccount       = "acc1a18042d81fb438d6"
	existing1200StockOwner         = "usr1a18042d81fb438d6"
	preRegistryVersion       int64 = 20261121160000
	// Последняя версия опубликованной цепочки Registry до смены ID kaname#543.
	postRegistryVersion int64 = 20261203100002
)

// Не parallel: production migrator использует глобальную настройку Goose.
// Исходная база совпадает с прежним D1200: удалены только два НОВЫХ файла,
// все прежние SQL-байты переданы provider без редактирования.
func TestResourcePublicCutoverUpgradesExisting1200(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	const prerequisite = "20261114110000_resource_compilers_bind_module_identity.sql"
	const cutover = "20261114130000_resource_decisions_compile_before_clock.sql"
	prior := fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "*.sql")
	require.NoError(t, err)
	omitted := 0
	var appendedVersions []int64
	for _, name := range names {
		versionText, _, hasSeparator := strings.Cut(name, "_")
		require.True(t, hasSeparator, "имя миграции содержит числовую версию: %s", name)
		migrationVersion, parseErr := strconv.ParseInt(versionText, 10, 64)
		require.NoError(t, parseErr)
		if migrationVersion > postRegistryVersion {
			continue
		}
		if migrationVersion > 20261114120000 || name == prerequisite {
			appendedVersions = append(appendedVersions, migrationVersion)
		}
		if name == prerequisite || name == cutover {
			omitted++
			continue
		}
		raw, readErr := migrations.FS.ReadFile(name)
		require.NoError(t, readErr)
		prior[name] = &fstest.MapFile{Data: raw}
	}
	require.Equal(t, 2, omitted, "исключены ровно новые1100/1300")
	initial, err := goose.NewProvider(goose.DialectPostgres, db, prior,
		goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	_, err = initial.UpTo(ctx, 20261114120000)
	require.NoError(t, err)
	version, err := initial.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(20261114120000), version)
	var absent bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT
 to_regprocedure('kaname._authority_resource_module_identity_v2(text,text,text)') IS NULL AND
 to_regprocedure('kaname.authority_resource_prewait_v2(jsonb,integer,integer)') IS NULL AND
 to_regclass('kaname.authority_writer_contract') IS NULL AND
 NOT EXISTS(SELECT 1 FROM public.goose_db_version WHERE version_id IN (20261114110000,20261114130000))`).Scan(&absent))
	require.True(t, absent, "предпосылка: старый1200 ещё не содержит Resource cutover и FULL")
	// Настоящее существующее состояние: tenant rows и законно активированный
	// текущий bundle. Ни phase, ни enforcement вручную не изменяются.
	pool, err := coredb.NewPool(ctx, pgtest.WithSearchPath(dsn, "kaname,public"))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	// Старый LOGIN получает прежний профиль до обновления.
	runtime := openRegistryUpgradeRuntime(t, ctx, db, pool)
	kac127SeedUserAndAccount(t, ctx, pool, "upgrade1200")
	bundle := semanticBundleDB(t, ctx, pool)
	owner := kanamepg.New(pool, nil)
	require.NoError(t, owner.StageAuthorityBundle(ctx, bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, bundle))
	requireExisting1200Phase(t, ctx, db, "active")
	readExisting1200Stock(t, ctx, db, false)
	before := resourceExisting1200State(t, ctx, db)
	var oldHistory json.RawMessage
	require.NoError(t, db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM public.goose_db_version v`).Scan(&oldHistory))
	// Этот exact production executor сам выбирает WithAllowMissing. Тест не
	// подставляет её как собственную опцию и не переписывает таблицу версий.
	runner, err := migratorrun.New(migratorrun.Config{Service: "kaname", Dialect: "postgres", DSN: dsn, FS: migrations.FS, MigrationsDir: "."})
	require.NoError(t, err)
	// Production Up до опубликованной версии применяет исторический cutover
	// и поставку Registry за один вызов.
	target := strconv.FormatInt(postRegistryVersion, 10)
	require.NoError(t, runner.Up(ctx, target))
	requireShippedRegistryUpgradeHistory(t, ctx, db)
	current := resourceExisting1200State(t, ctx, db)
	requireExisting1200RegistryDelta(t, before, current, true)
	requireExisting1200Phase(t, ctx, db, "transition")
	requireRegistryUpgradeContract(t, ctx, db, 1)
	stock := readExisting1200Stock(t, ctx, db, true)
	var ready bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT kaname.authority_resource_storage_v2('{"abi":1,"aliases":{"nlb":"loadbalancer"},"fallback":"identity"}'::jsonb)`).Scan(&ready))
	require.True(t, ready)
	requireExisting1200RuntimeCatalogAccess(t, ctx, runtime)
	runtimeRepo := kanamepg.New(runtime, nil)
	loaded, err := runtimeRepo.LoadAuthorityBundle(ctx, bundle.ModelSource())
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Nil(t, loaded, "переход закрывает старый bundle для того же runtime LOGIN")

	require.NoError(t, runner.Up(ctx, target), "повторный production upgrade идемпотентен")
	require.JSONEq(t, string(current), string(resourceExisting1200State(t, ctx, db)))
	require.True(t, stock == readExisting1200Stock(t, ctx, db, true), "повторный Up сохраняет факты, ledger и journal")
	var retainedHistory json.RawMessage
	require.NoError(t, db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(v) ORDER BY id)
 FROM public.goose_db_version v
 WHERE v.id IN (SELECT (old.entry->>'id')::bigint
                FROM jsonb_array_elements($1::jsonb) AS old(entry))`, string(oldHistory)).Scan(&retainedHistory))
	require.JSONEq(t, string(oldHistory), string(retainedHistory), "старые записи Goose не перенумерованы и не переписаны")
	// Старые строки сравниваются целиком по прежним ID; новые — по замкнутому
	// перечню версий реального FS. Последующие append не превращаются в «старые».
	var appendedRows int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*)
 FROM public.goose_db_version v
 WHERE v.id NOT IN (SELECT (old.entry->>'id')::bigint
                    FROM jsonb_array_elements($1::jsonb) AS old(entry))`, string(oldHistory)).Scan(&appendedRows))
	require.Equal(t, len(appendedVersions), appendedRows, "нет пропущенных, повторных или посторонних новых записей Goose")
	requiredVersions := append([]int64{20261114120000}, appendedVersions...)
	for _, v := range requiredVersions {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM public.goose_db_version WHERE version_id=$1 AND is_applied`, v).Scan(&count))
		require.Equal(t, 1, count, "ровно одна применённая запись версии%d", v)
	}

	// Down меняет каталог под действующим bundle текущей схемы. Готовим его
	// тем же owner lifecycle, которым была активирована историческая база.
	replacement := semanticBundleDB(t, ctx, pool)
	require.NotEqual(t, bundle.Identity().CatalogID, replacement.Identity().CatalogID)
	require.NoError(t, owner.StageAuthorityBundle(ctx, replacement))
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, replacement))
	requireExisting1200Phase(t, ctx, db, "active")
	loaded, err = runtimeRepo.LoadAuthorityBundle(ctx, replacement.ModelSource())
	require.NoError(t, err)
	require.Equal(t, replacement.Identity(), loaded.Identity())
	require.NoError(t, runner.Down(ctx, strconv.FormatInt(preRegistryVersion, 10)))
	version, err = goose.GetDBVersionContext(ctx, db)
	require.NoError(t, err)
	require.Equal(t, preRegistryVersion, version)
	requireExisting1200Phase(t, ctx, db, "transition")
	var downgraded map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(resourceExisting1200State(t, ctx, db), &downgraded))
	var legacyState map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(before, &legacyState))
	downgraded["catalog_resources"] = requireExisting1200NullChildRegistration(t, downgraded["catalog_resources"])
	for _, table := range []string{"accounts", "users", "catalog_modules", "catalog_resources", "catalog_verbs"} {
		require.JSONEq(t, string(legacyState[table]), string(downgraded[table]), table)
	}
	require.True(t, stock == readExisting1200Stock(t, ctx, db, true), "Down сохраняет установленные stock факты, ledger и journal")
}

func TestResourcePublicCutoverUpgradesActiveFullRegistryPredecessor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	// FULL appears after 1200. Use the actual last schema before Registry,
	// with its original publication table and no published revisions.
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	_, err = provider.UpTo(ctx, preRegistryVersion)
	require.NoError(t, err)
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, preRegistryVersion, version)
	pool, err := coredb.NewPool(ctx, pgtest.WithSearchPath(dsn, "kaname,public"))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	runtime := openRegistryUpgradeRuntime(t, ctx, db, pool)
	kac127SeedUserAndAccount(t, ctx, pool, "upgrade-full")
	owner := kanamepg.New(pool, nil)
	bundle := semanticBundleDB(t, ctx, pool)
	require.NoError(t, owner.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, owner.ActivateFullAuthorityBundle(ctx, bundle))
	requireExisting1200Phase(t, ctx, db, "active")
	requireRegistryUpgradeContract(t, ctx, db, 2)
	runtimeRepo := kanamepg.New(runtime, nil)
	require.NoError(t, runtimeRepo.ValidateFullAuthorityBundle(ctx, bundle))
	require.Error(t, runtimeRepo.ValidateStagedWriterContract(ctx))
	readExisting1200Stock(t, ctx, db, false)
	before := resourceExisting1200State(t, ctx, db)

	runner, err := migratorrun.New(migratorrun.Config{Service: "kaname", Dialect: "postgres", DSN: dsn, FS: migrations.FS, MigrationsDir: "."})
	require.NoError(t, err)
	target := strconv.FormatInt(postRegistryVersion, 10)
	require.NoError(t, runner.Up(ctx, target))
	requireShippedRegistryUpgradeHistory(t, ctx, db)
	current := resourceExisting1200State(t, ctx, db)
	requireExisting1200RegistryDelta(t, before, current, false)
	requireExisting1200Phase(t, ctx, db, "transition")
	requireRegistryUpgradeContract(t, ctx, db, 2)
	stock := readExisting1200Stock(t, ctx, db, true)
	requireExisting1200RuntimeCatalogAccess(t, ctx, runtime)
	loaded, err := runtimeRepo.LoadAuthorityBundle(ctx, bundle.ModelSource())
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Nil(t, loaded)
	require.Error(t, runtimeRepo.ValidateFullAuthorityBundle(ctx, bundle), "the previous FULL bundle closed at the catalog change")

	require.NoError(t, runner.Up(ctx, target), "repeated FULL upgrade is idempotent")
	require.JSONEq(t, string(current), string(resourceExisting1200State(t, ctx, db)))
	require.True(t, stock == readExisting1200Stock(t, ctx, db, true), "repeated Up preserves the stock facts and journal")
	currentBundle := semanticBundleDB(t, ctx, pool)
	require.NotEqual(t, bundle.Identity().CatalogID, currentBundle.Identity().CatalogID)
	require.NoError(t, owner.StageFullAuthorityBundle(ctx, currentBundle))
	require.NoError(t, owner.ActivateFullAuthorityBundle(ctx, currentBundle))
	requireExisting1200Phase(t, ctx, db, "active")
	requireRegistryUpgradeContract(t, ctx, db, 2)
	require.NoError(t, runtimeRepo.ValidateFullAuthorityBundle(ctx, currentBundle))
}

func requireShippedRegistryUpgradeHistory(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	registryVersion, err := goose.NumericComponent(migrations.RegistryDeliveryFile)
	require.NoError(t, err)
	names, err := fs.Glob(migrations.FS, "*.sql")
	require.NoError(t, err)
	var expected []int64
	for _, name := range names {
		version, err := goose.NumericComponent(name)
		require.NoError(t, err, "embedded migration %s", name)
		if version >= registryVersion && version <= postRegistryVersion {
			expected = append(expected, version)
		}
	}
	slices.Sort(expected)
	require.NotEmpty(t, expected)
	require.Equal(t, registryVersion, expected[0], "the embedded upgrade includes Registry delivery")
	require.Equal(t, postRegistryVersion, expected[len(expected)-1], "the embedded upgrade includes the published Registry tip")
	version, err := goose.GetDBVersionContext(ctx, db)
	require.NoError(t, err)
	require.Equal(t, postRegistryVersion, version, "production Up reaches the published Registry tip")

	rows, err := db.QueryContext(ctx, `SELECT version_id, is_applied
 FROM public.goose_db_version WHERE version_id >= $1 ORDER BY id`, registryVersion)
	require.NoError(t, err)
	defer rows.Close()
	var actual []int64
	for rows.Next() {
		var version int64
		var applied bool
		require.NoError(t, rows.Scan(&version, &applied))
		require.True(t, applied, "version %d has an applied receipt", version)
		actual = append(actual, version)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, expected, actual, "Registry delivery and its successors were applied in shipped order")
}

func openRegistryUpgradeRuntime(t *testing.T, ctx context.Context, db *sql.DB, owner *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	role := "resource_existing_" + strings.ReplaceAll(ids.NewID("rol"), "-", "_")
	quoted := pgx.Identifier{role}.Sanitize()
	password := ids.NewID("pwd")
	_, err := db.ExecContext(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+strings.ReplaceAll(password, "'", "''")+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, cleanupErr := db.ExecContext(cleanup, "DROP OWNED BY "+quoted)
		require.NoError(t, cleanupErr, "очистка grants старого runtime")
		_, cleanupErr = db.ExecContext(cleanup, "DROP ROLE "+quoted)
		require.NoError(t, cleanupErr, "удаление старого runtime LOGIN")
	})
	_, err = db.ExecContext(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, role)
	require.NoError(t, err)
	cfg := owner.Config()
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	cfg.AfterConnect = nil
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, runtime)
	return runtime
}

func requireExisting1200RuntimeCatalogAccess(t *testing.T, ctx context.Context, runtime *pgxpool.Pool) {
	t.Helper()
	var effective, session string
	require.NoError(t, runtime.QueryRow(ctx, `SELECT current_user,session_user`).Scan(&effective, &session))
	require.Equal(t, runtime.Config().ConnConfig.User, effective)
	require.Equal(t, effective, session)
	var elevated bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit OR has_schema_privilege(current_user,'kaname','CREATE') FROM pg_catalog.pg_roles WHERE rolname=current_user`).Scan(&elevated))
	require.False(t, elevated)
	var ready bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT kaname.authority_resource_storage_v2('{"abi":1,"aliases":{"nlb":"loadbalancer"},"fallback":"identity"}'::jsonb)`).Scan(&ready))
	require.True(t, ready, "readiness доступна прежнему runtime LOGIN")
	// Реальный preclock population read тем же старым LOGIN, без новых GRANT.
	var populationGeneration, populationRevision string
	var populationRows int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT generation,row_count,revision_sum FROM kaname.authority_policy_population_read(100000)`).Scan(&populationGeneration, &populationRows, &populationRevision))
	require.NotEmpty(t, populationGeneration)
	require.Positive(t, populationRows)
	require.NotEmpty(t, populationRevision)
	for _, signature := range []string{
		"authority_resource_storage_v2(jsonb)",
		"authority_policy_population_read(integer)",
		"authority_resource_enter_v2(text,text[],jsonb,text,text,text)",
		"authority_resource_source_enter_v2(text,text[],jsonb,text,text,text)",
		"authority_resource_prewait_v2(jsonb,integer,integer)",
		"authority_resource_finalize_v2(jsonb,integer,integer)",
		"authority_resource_assert_body_v2(jsonb)",
		"authority_resource_object_body_values_v2()",
		"authority_resource_object_step_v2(integer)",
		"authority_resource_registration_body_values_v2()",
		"authority_resource_registration_step_v2(integer)",
		"authority_resource_registration_command_values_v2(jsonb)",
	} {
		var allowed bool
		require.NoError(t, runtime.QueryRow(ctx, `SELECT has_function_privilege(current_user,'kaname.'||$1,'EXECUTE')`, signature).Scan(&allowed))
		require.True(t, allowed, "публичная функция %s", signature)
	}
	for _, signature := range []string{
		"_authority_resource_object_prepare_v2(jsonb,integer,integer)",
		"_authority_resource_registration_prepare_v2(jsonb,integer,integer)",
		"_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)",
		"_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)",
		"_authority_resource_refusal_prepare_v2(jsonb,integer,integer)",
	} {
		var allowed bool
		require.NoError(t, runtime.QueryRow(ctx, `SELECT has_function_privilege(current_user,'kaname.'||$1,'EXECUTE')`, signature).Scan(&allowed))
		require.False(t, allowed, "private compiler %s остаётся закрытым", signature)
	}
}

func requireExisting1200Phase(t *testing.T, ctx context.Context, db *sql.DB, expected string) {
	t.Helper()
	var phase, enforcement string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT a.phase,p.enforcement FROM kaname.authority_semantic_identity a CROSS JOIN kaname.authority_writer_protocol p`).Scan(&phase, &enforcement))
	require.Equal(t, expected, phase)
	require.Equal(t, "strict", enforcement)
}

func requireRegistryUpgradeContract(t *testing.T, ctx context.Context, db *sql.DB, expected int) {
	t.Helper()
	var required, staged int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT required_contract,staged_contract FROM kaname.authority_writer_contract WHERE singleton`).Scan(&required, &staged))
	require.Equal(t, expected, required)
	require.Equal(t, expected, staged)
}

func requireExisting1200RegistryDelta(t *testing.T, before, after json.RawMessage, addsChildRegistration bool) {
	t.Helper()
	var state map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(after, &state))
	for _, table := range []string{"accounts", "users"} {
		var rows []map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(state[table], &rows))
		for _, row := range rows {
			require.JSONEq(t, "{}", string(row["access_labels"]))
			delete(row, "access_labels")
		}
		var err error
		state[table], err = json.Marshal(rows)
		require.NoError(t, err)
	}
	catalog := []struct{ table, added string }{
		{"catalog_resources", `{
 "module":"iam","resource":"accessLabel","dotted":"iam.accessLabel","object_type":"iam_grant_access_label",
 "live":true,"module_live":true,"retired_at":null,"retired_reason":null,"superseded_by":null,
 "parent_types":[],"parent_names":[],"writes":[],"public_read_to_children":false,
 "permanent_project":false,"project_bindings_held":false,"child_registration":null
}`},
		{"catalog_verbs", `{
 "module":"iam","resource":"accessLabel","verb":"apply","live":true,"resource_live":true,
 "per_object":false,"retired_at":null,"retired_reason":null,"container_parent":null,"container_relation":null
}`},
	}
	for _, entry := range catalog {
		var rows []json.RawMessage
		require.NoError(t, json.Unmarshal(state[entry.table], &rows))
		kept := make([]json.RawMessage, 0, len(rows))
		for _, row := range rows {
			var key struct{ Module, Resource string }
			require.NoError(t, json.Unmarshal(row, &key))
			if key.Module == "iam" && key.Resource == "accessLabel" {
				require.JSONEq(t, entry.added, string(row))
				continue
			}
			kept = append(kept, row)
		}
		require.Len(t, kept, len(rows)-1, "registry adds exactly one %s row", entry.table)
		var err error
		state[entry.table], err = json.Marshal(kept)
		require.NoError(t, err)
	}
	if addsChildRegistration {
		state["catalog_resources"] = requireExisting1200NullChildRegistration(t, state["catalog_resources"])
	}
	var identities []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(state["identity"], &identities))
	require.Len(t, identities, 1)
	require.JSONEq(t, `"transition"`, string(identities[0]["phase"]))
	identities[0]["phase"] = json.RawMessage(`"active"`)
	var err error
	state["identity"], err = json.Marshal(identities)
	require.NoError(t, err)
	// The two catalog inserts invalidate ROOT. The folded owner and cluster
	// facts invalidate their scope, and the owner fact also invalidates its user.
	state["policy_epochs"] = existing1200NormalizeEpochs(t, state["policy_epochs"], "key", map[string]int64{
		"*": 2, "scope:" + existing1200StockAccount: 2, "user:" + existing1200StockOwner: 1,
	})
	state["binding_epochs"] = existing1200NormalizeEpochs(t, state["binding_epochs"], "scope", map[string]int64{
		"": 2, existing1200StockAccount: 1,
	})
	normalized, err := json.Marshal(state)
	require.NoError(t, err)
	require.JSONEq(t, string(before), string(normalized), "Registry preserves the rest of the historical state")
}

func requireExisting1200NullChildRegistration(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	var resources []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &resources))
	require.NotEmpty(t, resources)
	for _, resource := range resources {
		require.JSONEq(t, "null", string(resource["child_registration"]), "прежний ресурс не получил неявный opt-in")
		delete(resource, "child_registration")
	}
	normalized, err := json.Marshal(resources)
	require.NoError(t, err)
	return normalized
}

func existing1200NormalizeEpochs(t *testing.T, raw json.RawMessage, identity string, deltas map[string]int64) json.RawMessage {
	t.Helper()
	var rows []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &rows))
	for _, row := range rows {
		var key string
		require.NoError(t, json.Unmarshal(row[identity], &key))
		delta, changed := deltas[key]
		if !changed {
			continue
		}
		var revision int64
		require.NoError(t, json.Unmarshal(row["revision"], &revision))
		require.GreaterOrEqual(t, revision, delta)
		row["revision"] = json.RawMessage(strconv.FormatInt(revision-delta, 10))
		delete(deltas, key)
	}
	require.Empty(t, deltas, "all expected epoch coordinates must exist")
	normalized, err := json.Marshal(rows)
	require.NoError(t, err)
	return normalized
}

func readExisting1200Stock(t *testing.T, ctx context.Context, db *sql.DB, installed bool) string {
	t.Helper()
	const stockBinding = "acb13303edeb2b3605c8"
	const parent = "cluster:cluster_root"
	var counts [6]int
	var physical string
	require.NoError(t, db.QueryRowContext(ctx, `WITH facts AS (
 SELECT * FROM ONLY kaname.relation_fact WHERE object_type='account' AND object_id=$1 AND relation IN ('owner','cluster')
), ledger AS (
 SELECT * FROM ONLY kaname.access_binding_emitted_tuples WHERE object='account:'||$1 AND relation='owner'
), journal AS (
 SELECT * FROM ONLY kaname.fga_outbox WHERE payload->>'object'='account:'||$1 AND payload->>'relation' IN ('owner','cluster')
), folded AS (
 SELECT f.relation, f.subject FROM facts f JOIN journal j ON j.created_at=f.source_version
 WHERE f.condition_name='' AND f.condition_params='{}'::jsonb AND j.event_type='fga.tuple.write'
   AND j.payload=jsonb_build_object('user',f.subject,'relation',f.relation,'object','account:'||$1)
) SELECT
 (SELECT count(*) FROM facts),
 (SELECT count(*) FROM ledger),
 (SELECT count(*) FROM ledger WHERE (binding_id,fga_user,source,member_object_type,member_object_id)=($3,'user:'||$2,'binding','','')),
 (SELECT count(*) FROM journal),
 (SELECT count(*) FROM folded WHERE (relation,subject)=('owner','user:'||$2)),
 (SELECT count(*) FROM folded WHERE (relation,subject)=('cluster',$4)),
 jsonb_build_object('facts',(SELECT jsonb_agg(to_jsonb(f) ORDER BY relation,subject) FROM facts f),
  'ledger',(SELECT jsonb_agg(to_jsonb(l) ORDER BY binding_id,fga_user,source) FROM ledger l),
  'journal',(SELECT jsonb_agg(to_jsonb(j) ORDER BY id) FROM journal j))::text`,
		existing1200StockAccount, existing1200StockOwner, stockBinding, parent).
		Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5], &physical))
	want := [6]int{}
	if installed {
		want = [6]int{2, 1, 1, 2, 1, 1}
	}
	require.Equal(t, want, counts, "stock facts, exact owner ledger and source journals")
	return physical
}

func resourceExisting1200State(t *testing.T, ctx context.Context, db *sql.DB) json.RawMessage {
	t.Helper()
	var raw json.RawMessage
	require.NoError(t, db.QueryRowContext(ctx, `SELECT jsonb_build_object(
 'accounts',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY id),'[]') FROM kaname.accounts x),
 'users',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY id),'[]') FROM kaname.users x),
 'catalog_modules',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]') FROM kaname.catalog_module x),
 'catalog_resources',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]') FROM kaname.catalog_resource x),
 'catalog_verbs',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]') FROM kaname.catalog_verb x),
 'protocol',(SELECT jsonb_agg(to_jsonb(x)) FROM kaname.authority_writer_protocol x),
 'identity',(SELECT jsonb_agg(to_jsonb(x)) FROM kaname.authority_semantic_identity x),
 'handoff',(SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') FROM kaname.authority_bundle_handoff x),
 'policy_epochs',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY key),'[]') FROM kaname.authority_policy_epoch x),
 'binding_epochs',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY scope),'[]') FROM kaname.authority_binding_epoch x)
 )`).Scan(&raw))
	return raw
}
