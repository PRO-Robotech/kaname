// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding_test

// verifies https://github.com/PRO-Robotech/kaname/issues/983
// Консервативный гейт установленной схемы для проверенного графа вызовов триггеров.
// Это детектор изменений, не общий парсер SQL и не песочница DDL администратора.

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/testsupport/authoritycallbacks"
	"github.com/stretchr/testify/require"
)

// 20261130005000: three constant TG_OP transition scans feed one read-only
// grouped coordinate query. Its only custom callee is inside a string.
const ppNamedGuardDigest = "8931f3650f4fd5acb34b92b587362348bd6a3f2e97671468f875d87ba1560ab9"
const ppNamedGuardSignature = "kaname._authority_binding_named_target_changed_v1()"
const ppNamedCoordinatesSignature = "kaname._authority_binding_target_coordinates_v1(p_target jsonb)"

const (
	ppRoleProjectionRowsSignature = "kaname._authority_role_gen1_projection_rows_v1(p_role_id text, p_invoker oid, p_rows integer)"
	ppRoleProjectionRowsDigest    = "b9dfda84d4f350f6bd33468746985a5add82b9e4411119fb1407e1cc882048c6"
)

const (
	ppWithdrawalStorageSignature = "kaname._authority_unregister_role_storage_v1(p_create boolean)"
	ppWithdrawalStorageDigest    = "420f3654b721e2054abb50523b7b281790b2bc5e89f42a07627d662fe90905a1"
	ppWithdrawalOrderSignature   = "kaname._authority_unregister_role_order_storage_v1(p_create boolean)"
	ppWithdrawalOrderDigest      = "b5dbc9589b67e1a46ebec18c580455d5dc7d7ec2bb6418206e5c001b80d84f02"
)

func TestPermanentProjectCommand_InstalledTriggerGraphIsClosed(t *testing.T) {
	w := newPPWorld(t)
	authoritycallbacks.AssertReviewedGraph(t, w.ctx, w.pool)
	funcs := map[uint32]ppTriggerFunction{}
	rows, err := w.pool.Query(w.ctx, `SELECT p.oid,p.proname,p.prosrc,l.lanname,n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' FROM pg_proc p
        JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
        WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND p.prokind='f'`)
	require.NoError(t, err)
	for rows.Next() {
		var oid uint32
		var f ppTriggerFunction
		require.NoError(t, rows.Scan(&oid, &f.name, &f.body, &f.language, &f.signature))
		funcs[oid] = f
	}
	require.NoError(t, rows.Err())
	rows.Close()
	// The named-coordinate edge, metadata triggers, and withdrawal storage graph
	// must retain their exact installed identity and mode.
	for _, expected := range []struct {
		signature, digest, language, volatility string
		definer, ownerOnly                      bool
	}{
		{ppNamedGuardSignature, ppNamedGuardDigest, "plpgsql", "v", true, false},
		{ppNamedCoordinatesSignature, "f1811fdaf40a990231f3ada3ab41e1088b1dd9b500413685b0b2f24d3e15754e", "sql", "i", false, false},
		// Общий триггер свежести из 20261128004000 и триггер неизменяемости из 20261130085000.
		{"kaname._authority_metadata_access_label_freshness_v1()", "63c255a81eb0a63397307671b06f1279a493899018ce54bc924fc19bbf35c5c6", "plpgsql", "v", false, false},
		{"kaname.access_labels_immutable_v1()", "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4", "plpgsql", "v", false, false},
		{ppRoleProjectionRowsSignature, ppRoleProjectionRowsDigest, "plpgsql", "v", false, true},
		{ppWithdrawalStorageSignature, ppWithdrawalStorageDigest, "plpgsql", "v", false, true},
		{ppWithdrawalOrderSignature, ppWithdrawalOrderDigest, "plpgsql", "v", false, true},
		{"kaname._authority_unregister_role_observe_v1()", "27d1fb212715101794fd379fed494c6148b9d3a88bcdf264ec9ad82b4d3f1a93", "plpgsql", "v", true, true},
		{"kaname._authority_unregister_role_order_observe_v1()", "9f25bd24b521664cddec3aa4968f371912a9c6f9669d531a0ad73235f6554881", "plpgsql", "v", true, true},
	} {
		var matches bool
		require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_proc p
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE n.nspname||'.'||p.proname||'('||pg_catalog.pg_get_function_identity_arguments(p.oid)||')'=$1
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=$2
 AND l.lanname=$3 AND p.provolatile::text=$4 AND p.prosecdef=$5
 AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='kaname.authority_writer_protocol'::regclass)
 AND replace(array_to_string(p.proconfig,';'),' ','')='search_path=pg_catalog,pg_temp'
 AND (NOT $6::boolean OR NOT EXISTS (
   SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
   WHERE a.grantee<>p.proowner)))`, expected.signature, expected.digest, expected.language,
			expected.volatility, expected.definer, expected.ownerOnly).Scan(&matches))
		require.True(t, matches, "%s", expected.signature)
	}
	var roots []ppTriggerRoot
	rows, err = w.pool.Query(w.ctx, `SELECT t.tgfoid,n.nspname||'.'||c.relname||'/'||t.tgname
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE NOT t.tgisinternal`)
	require.NoError(t, err)
	for rows.Next() {
		var root ppTriggerRoot
		require.NoError(t, rows.Scan(&root.oid, &root.label))
		roots = append(roots, root)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	// Сначала собираем все отказы достижимого графа; первый EXECUTE не обрывает
	// перепись остальных функций и последующие физические schema guards.
	if census := ppTriggerGraphCensus(funcs, roots); len(census) != 0 {
		t.Errorf("непроверенный callback graph:\n%s", strings.Join(census, "\n"))
	}
	assertPPMembershipPageAttachments(t, w)
	var bad int
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_constraint WHERE contype='f'
        AND conrelid IN ('kaname.resource_mirror'::regclass,'kaname.resource_parent_edge'::regclass,'kaname.registration_catalog_fence'::regclass)`).Scan(&bad))
	require.Zero(t, bad, "incoming FK actions require a new graph proof")
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_rewrite WHERE ev_class IN
        ('kaname.resource_mirror'::regclass,'kaname.resource_parent_edge'::regclass,'kaname.catalog_resource'::regclass,'kaname.registration_catalog_fence'::regclass)`).Scan(&bad))
	require.Zero(t, bad, "physical rewrite callbacks are not part of the approved graph")
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_class WHERE oid IN
        ('kaname.resource_mirror'::regclass,'kaname.resource_parent_edge'::regclass,'kaname.resource_registration_command'::regclass,'kaname.catalog_resource'::regclass,'kaname.registration_catalog_fence'::regclass)
        AND (relrowsecurity OR relforcerowsecurity)`).Scan(&bad))
	require.Zero(t, bad, "RLS callbacks require a new graph proof")
	// The dynamic SELECT in the pinned role projection census reads exactly
	// these physical tables. Rules, inheritance or RLS would add another path.
	var projectionTables int
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_class c WHERE c.oid IN (
        'kaname.role_rule_selectors'::regclass,'kaname.role_verb'::regclass,'kaname.role_rule_ref'::regclass,
        'kaname.role_create_binding_rule'::regclass,'kaname.role_bind_role_rule'::regclass,'kaname.role_selector_verbs_pending'::regclass)
        AND c.relkind='r' AND NOT (c.relispartition OR c.relhassubclass OR c.relrowsecurity OR c.relforcerowsecurity)
        AND NOT EXISTS (SELECT FROM pg_rewrite r WHERE r.ev_class=c.oid)`).Scan(&projectionTables))
	require.Equal(t, 6, projectionTables)
	// Остаток графа включает AFTER STATEMENT epoch и page callbacks, два metadata,
	// два withdrawal и четыре Iori registration callback. Для каждого закреплены имя, функция,
	// событие, режим, transition tables, наличие условия и число аргументов.
	var callbacks []string
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT array_agg(
 c.relname||'|'||t.tgname||'|'||n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')'||
 '|'||t.tgtype::text||'|'||t.tgenabled::text||'|'||coalesce(t.tgoldtable::text,'')||'|'||coalesce(t.tgnewtable::text,'')||
 '|'||t.tgnargs::text||'|'||(t.tgqual IS NOT NULL)::text||'|'||t.tgdeferrable::text||'|'||t.tginitdeferred::text
 ORDER BY c.relname COLLATE "C",t.tgname COLLATE "C")
 FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
 JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_class c ON c.oid=t.tgrelid
        WHERE t.tgrelid IN ('kaname.resource_mirror'::regclass,'kaname.resource_parent_edge'::regclass)
        AND NOT t.tgisinternal AND NOT (
 p.proname IN ('resource_mirror_keeps_the_bound_project','resource_parent_edge_keeps_the_bound_project','resource_registration_locks_writers') OR
 (t.tgname='authority_protocol_row' AND t.tgfoid='kaname.authority_protocol_row_guard()'::regprocedure AND t.tgtype=31 AND t.tgenabled='O') OR
 (t.tgname='authority_protocol_statement' AND t.tgfoid='kaname.authority_protocol_statement_guard()'::regprocedure AND t.tgtype=62 AND t.tgenabled='O') OR
 (t.tgname='authority_resource_effect_applied' AND t.tgfoid='kaname._authority_resource_effect_applied_v2()'::regprocedure AND t.tgtype=29 AND t.tgenabled='O'))`).Scan(&callbacks))
	require.Equal(t, []string{
		// 20261126080000 AFTER UPDATE WHEN labels change; 20261123230000 BEFORE INSERT/UPDATE.
		"resource_mirror|access_labels_000_commit_freshness|kaname._authority_metadata_access_label_freshness_v1()|17|O|||0|true|false|false",
		"resource_mirror|access_labels_immutable|kaname.access_labels_immutable_v1()|23|O|||0|false|false|false",
		"resource_mirror|binding_epoch_delete|kaname.authority_binding_epoch_changed()|8|O|old_epoch_rows||0|false|false|false",
		"resource_mirror|binding_epoch_insert|kaname.authority_binding_epoch_changed()|4|O||new_epoch_rows|0|false|false|false",
		"resource_mirror|binding_epoch_truncate|kaname.authority_binding_epoch_changed()|32|O|||0|false|false|false",
		"resource_mirror|binding_epoch_update|kaname.authority_binding_epoch_changed()|16|O|old_epoch_rows|new_epoch_rows|0|false|false|false",
		"resource_mirror|iori_registration_delete|kaname.iori_registration_capture()|9|A|||0|true|false|false",
		"resource_mirror|iori_registration_insert|kaname.iori_registration_capture()|5|A|||0|true|false|false",
		"resource_mirror|iori_registration_no_truncate|kaname.iori_registration_capture()|34|A|||0|false|false|false",
		"resource_mirror|iori_registration_update|kaname.iori_registration_capture()|17|A|||0|true|false|false",
		"resource_mirror|page_changes_delete|kaname_history.queue_page_changes()|8|A|old_page_rows||0|false|false|false",
		"resource_mirror|page_changes_insert|kaname_history.queue_page_changes()|4|A||new_page_rows|0|false|false|false",
		"resource_mirror|page_changes_truncate|kaname_history.queue_page_changes()|32|A|||0|false|false|false",
		"resource_mirror|page_changes_update|kaname_history.queue_page_changes()|16|A|old_page_rows|new_page_rows|0|false|false|false",
		"resource_mirror|policy_epoch_delete|kaname.authority_policy_changed()|8|O|old_policy_rows||0|false|false|false",
		"resource_mirror|policy_epoch_insert|kaname.authority_policy_changed()|4|O||new_policy_rows|0|false|false|false",
		"resource_mirror|policy_epoch_truncate|kaname.authority_policy_changed()|32|O|||0|false|false|false",
		"resource_mirror|policy_epoch_update|kaname.authority_policy_changed()|16|O|old_policy_rows|new_policy_rows|0|false|false|false",
		"resource_mirror|resource_mirror_000_gen1_role_withdrawal|kaname._authority_unregister_role_observe_v1()|29|A|||0|false|false|false",
		"resource_mirror|resource_mirror_001_gen1_role_withdrawal_order|kaname._authority_unregister_role_order_observe_v1()|9|A|||0|false|false|false",
		"resource_parent_edge|binding_epoch_delete|kaname.authority_binding_epoch_changed()|8|O|old_epoch_rows||0|false|false|false",
		"resource_parent_edge|binding_epoch_insert|kaname.authority_binding_epoch_changed()|4|O||new_epoch_rows|0|false|false|false",
		"resource_parent_edge|binding_epoch_truncate|kaname.authority_binding_epoch_changed()|32|O|||0|false|false|false",
		"resource_parent_edge|binding_epoch_update|kaname.authority_binding_epoch_changed()|16|O|old_epoch_rows|new_epoch_rows|0|false|false|false",
		"resource_parent_edge|page_changes_delete|kaname_history.queue_page_changes()|8|A|old_page_rows||0|false|false|false",
		"resource_parent_edge|page_changes_insert|kaname_history.queue_page_changes()|4|A||new_page_rows|0|false|false|false",
		"resource_parent_edge|page_changes_truncate|kaname_history.queue_page_changes()|32|A|||0|false|false|false",
		"resource_parent_edge|page_changes_update|kaname_history.queue_page_changes()|16|A|old_page_rows|new_page_rows|0|false|false|false",
		"resource_parent_edge|policy_epoch_delete|kaname.authority_policy_changed()|8|O|old_policy_rows||0|false|false|false",
		"resource_parent_edge|policy_epoch_insert|kaname.authority_policy_changed()|4|O||new_policy_rows|0|false|false|false",
		"resource_parent_edge|policy_epoch_truncate|kaname.authority_policy_changed()|32|O|||0|false|false|false",
		"resource_parent_edge|policy_epoch_update|kaname.authority_policy_changed()|16|O|old_policy_rows|new_policy_rows|0|false|false|false",
	}, callbacks, "ожидаются точные epoch, page, metadata, withdrawal и Iori registration callbacks")
	// Prove the exact WHEN expression and unrestricted column set of both metadata triggers.
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='kaname.resource_mirror'::regclass AND t.tgattr=''::int2vector AND t.tgconstraint=0
 AND ((t.tgname='access_labels_000_commit_freshness' AND pg_catalog.pg_get_triggerdef(t.oid)
  LIKE '% WHEN ((old.access_labels IS DISTINCT FROM new.access_labels)) EXECUTE FUNCTION %')
 OR (t.tgname='access_labels_immutable' AND t.tgqual IS NULL))`).Scan(&bad))
	require.Equal(t, 2, bad)
	// The first withdrawal observer tracks only identity, version and parent changes.
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='kaname.resource_mirror'::regclass AND t.tgconstraint=0
 AND ((t.tgname='resource_mirror_000_gen1_role_withdrawal' AND ARRAY(
   SELECT a.attname::text FROM pg_catalog.unnest(t.tgattr::smallint[]) WITH ORDINALITY AS c(attnum,position)
   JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=c.attnum
   ORDER BY c.position
 )=ARRAY['object_type','object_id','source_version','parent_account_id','parent_project_id'])
 OR (t.tgname='resource_mirror_001_gen1_role_withdrawal_order' AND t.tgattr=''::int2vector))`).Scan(&bad))
	require.Equal(t, 2, bad, "withdrawal callbacks retain their reviewed event columns")
	// AFTER ROW обязан подтвердить каждый реально применённый эффект. Его
	// точное тело закреплено AssertReviewedGraph; BEFORE попытка не заменяет
	// required-consumption, а legacy без manifest остаётся no-op.
	var applied int
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_trigger t
 WHERE t.tgrelid IN ('kaname.resource_mirror'::regclass,'kaname.resource_parent_edge'::regclass)
 AND NOT t.tgisinternal AND t.tgname='authority_resource_effect_applied'
 AND t.tgfoid='kaname._authority_resource_effect_applied_v2()'::regprocedure
 AND t.tgtype=29 AND t.tgenabled='O'`).Scan(&applied))
	require.Equal(t, 2, applied, "обязательный AFTER-consumption установлен на обеих проекциях")
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid IN
        ('kaname.resource_mirror'::regclass,'kaname.resource_parent_edge'::regclass)
        AND pg_get_constraintdef(oid) LIKE '%kaname.%'`).Scan(&bad))
	require.Zero(t, bad, "physical checks must remain built-in expressions, without custom callbacks")
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace='kaname'::regnamespace
        AND proname IN ('registration_catalog_fence_mint','registration_catalog_fence_ensure','registration_catalog_fence_forget','registration_catalog_fence_refuses_truncate')
        AND (prosecdef OR provolatile<>'v')`).Scan(&bad))
	require.Zero(t, bad, "witness cannot introduce a definer privilege or cached snapshot")
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
        WHERE t.tgrelid='kaname.registration_catalog_fence'::regclass AND NOT t.tgisinternal
        AND p.proname NOT IN ('registration_catalog_fence_mint','registration_catalog_fence_refuses_truncate','resource_registration_locks_writers')`).Scan(&bad))
	require.Zero(t, bad, "witness mint graph has no unreviewed callbacks")
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_constraint WHERE contype='c'
        AND conrelid IN ('kaname.catalog_resource'::regclass,'kaname.registration_catalog_fence'::regclass)
        AND pg_get_constraintdef(oid) LIKE '%kaname.%'`).Scan(&bad))
	require.Zero(t, bad, "catalog/witness checks cannot hide custom callbacks")
}

type ppMembershipPageAttachment struct {
	table, name, function     string
	event                     int16
	oldRows, newRows, columns string
	deferred                  bool
}

func assertPPMembershipPageAttachments(t *testing.T, w *ppWorld) {
	t.Helper()
	// 20261224044000 names 16 graph sources and six separate role projection
	// tables. Each source sends its own old/new transition rows to the queue.
	var expected []ppMembershipPageAttachment
	for _, table := range []string{
		"accounts", "projects", "roles", "groups", "service_accounts", "memberships", "grant_delegations",
		"cluster_admin_grants", "group_members", "access_bindings", "access_binding_subjects",
		"access_binding_target_members", "access_binding_emitted_tuples", "resource_mirror", "resource_parent_edge", "relation_fact",
		"role_rule_selectors", "role_selector_verbs_pending", "role_verb", "role_rule_ref", "role_create_binding_rule", "role_bind_role_rule",
	} {
		for _, change := range []struct {
			name             string
			event            int16
			oldRows, newRows string
		}{
			{"page_changes_insert", 4, "", "new_page_rows"},
			{"page_changes_update", 16, "old_page_rows", "new_page_rows"},
			{"page_changes_delete", 8, "old_page_rows", ""},
			{"page_changes_truncate", 32, "", ""},
		} {
			expected = append(expected, ppMembershipPageAttachment{
				table: "kaname." + table, name: change.name, function: "kaname_history.queue_page_changes()",
				event: change.event, oldRows: change.oldRows, newRows: change.newRows,
			})
		}
	}
	expected = append(expected,
		ppMembershipPageAttachment{table: "kaname_history.page_changes", name: "page_changes_flush",
			function: "kaname_history.flush_page_changes()", event: 5, deferred: true},
		ppMembershipPageAttachment{table: "kaname.memberships", name: "membership_instance_changed",
			function: "kaname_history.track_membership()", event: 29, columns: "id,user_id,account_id,state"},
		ppMembershipPageAttachment{table: "kaname.memberships", name: "membership_instances_truncated",
			function: "kaname_history.track_membership()", event: 32},
		ppMembershipPageAttachment{table: "kaname.human_sessions", name: "operation_session_membership",
			function: "kaname.bind_membership_generation()", event: 23, columns: "operation_membership_generation,operation_scope"},
	)
	rows, err := w.pool.Query(w.ctx, `SELECT n.nspname||'.'||c.relname,t.tgname,
   f.nspname||'.'||p.proname||'('||pg_catalog.pg_get_function_identity_arguments(p.oid)||')',
   t.tgtype,coalesce(t.tgoldtable::text,''),coalesce(t.tgnewtable::text,''),
   coalesce(array_to_string(ARRAY(SELECT a.attname::text
       FROM pg_catalog.unnest(t.tgattr::smallint[]) WITH ORDINALITY AS col(attnum,ord)
       JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=col.attnum ORDER BY col.ord),','),''),
   t.tgconstraint<>0,
   NOT t.tgisinternal AND t.tgenabled='A' AND t.tgparentid=0
      AND t.tgconstrrelid=0 AND t.tgconstrindid=0 AND t.tgqual IS NULL
      AND t.tgnargs=0 AND octet_length(t.tgargs)=0
      AND CASE WHEN t.tgconstraint=0 THEN NOT t.tgdeferrable AND NOT t.tginitdeferred
          ELSE coalesce(t.tgdeferrable AND t.tginitdeferred AND x.contype='t'
               AND x.conrelid=t.tgrelid AND x.conname=t.tgname AND x.condeferrable AND x.condeferred,false) END
 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_namespace f ON f.oid=p.pronamespace
 LEFT JOIN pg_catalog.pg_constraint x ON x.oid=t.tgconstraint
 WHERE t.tgfoid IN ('kaname_history.queue_page_changes()'::regprocedure,'kaname_history.flush_page_changes()'::regprocedure,
                    'kaname_history.track_membership()'::regprocedure,'kaname.bind_membership_generation()'::regprocedure)
    OR t.tgname IN ('page_changes_insert','page_changes_update','page_changes_delete','page_changes_truncate',
                    'page_changes_flush','membership_instance_changed','membership_instances_truncated','operation_session_membership')
    OR (n.nspname='kaname_history' AND c.relname IN ('page_changes','page_revisions',
        'membership_instances','membership_access','membership_changes'))`)
	require.NoError(t, err)
	var installed []ppMembershipPageAttachment
	for rows.Next() {
		var a ppMembershipPageAttachment
		var valid bool
		require.NoError(t, rows.Scan(&a.table, &a.name, &a.function, &a.event, &a.oldRows, &a.newRows, &a.columns, &a.deferred, &valid))
		require.True(t, valid, "%s/%s attachment mode", a.table, a.name)
		installed = append(installed, a)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.ElementsMatch(t, expected, installed, "membership and page revision trigger attachments")

	// Writes from the reviewed bodies land in these tables. Their only
	// callback is the deferred queue drain covered by the exact inventory.
	var privateTables int
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT count(*) FROM pg_catalog.pg_class c
 WHERE c.relnamespace='kaname_history'::regnamespace
   AND c.relname IN ('page_changes','page_revisions','membership_instances','membership_access','membership_changes')
   AND c.relkind='r' AND c.relpersistence='p'
   AND NOT (c.relhasrules OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_rewrite r WHERE r.ev_class=c.oid)
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_constraint k WHERE k.contype='f' AND c.oid IN (k.conrelid,k.confrelid))
   AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_proc p ON p.oid=d.refobjid
                   WHERE d.refclassid='pg_catalog.pg_proc'::regclass AND p.pronamespace<>'pg_catalog'::regnamespace
                     AND ((d.classid='pg_catalog.pg_constraint'::regclass AND EXISTS
                              (SELECT FROM pg_catalog.pg_constraint k WHERE k.oid=d.objid AND k.conrelid=c.oid))
                       OR (d.classid='pg_catalog.pg_attrdef'::regclass AND EXISTS
                              (SELECT FROM pg_catalog.pg_attrdef a WHERE a.oid=d.objid AND a.adrelid=c.oid))
                       OR (d.classid='pg_catalog.pg_class'::regclass AND EXISTS
                              (SELECT FROM pg_catalog.pg_index i WHERE i.indexrelid=d.objid AND i.indrelid=c.oid))))`).Scan(&privateTables))
	require.Equal(t, 5, privateTables, "private revision and membership tables have the reviewed callback graph")
}

type ppTriggerFunction struct{ name, body, language, signature string }
type ppTriggerRoot struct {
	oid   uint32
	label string
}
type ppTriggerCall struct {
	name   string
	offset int
}

// Каждая функция проверяется один раз. Отсортированные roots и callees дают
// детерминированный первый путь; все EXECUTE offsets этой функции остаются в census.
// Разрешение имени консервативно: сохраняем все overloads/схемы с этим именем.
func ppTriggerGraphCensus(funcs map[uint32]ppTriggerFunction, roots []ppTriggerRoot) []string {
	byName := map[string][]uint32{}
	for oid, f := range funcs {
		byName[f.name] = append(byName[f.name], oid)
	}
	for name := range byName {
		sort.Slice(byName[name], func(i, j int) bool {
			a, b := byName[name][i], byName[name][j]
			if funcs[a].signature != funcs[b].signature {
				return funcs[a].signature < funcs[b].signature
			}
			return a < b
		})
	}
	roots = append([]ppTriggerRoot(nil), roots...)
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].label != roots[j].label {
			return roots[i].label < roots[j].label
		}
		return roots[i].oid < roots[j].oid
	})
	type visit struct {
		oid        uint32
		root, path string
	}
	var queue []visit
	for _, root := range roots {
		queue = append(queue, visit{root.oid, root.label, funcs[root.oid].signature})
	}
	stripComments := regexp.MustCompile(`(?s)/\*.*?\*/|(?m)--[^\n]*`)
	writes := regexp.MustCompile(`(?i)\b(?:insert\s+into|update|delete\s+from|merge\s+into)\s+(?:only\s+)?(?:kaname\.)?resource_(?:mirror|parent_edge)\b`)
	seen := map[uint32]bool{}
	var census []string
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if seen[v.oid] {
			continue
		}
		seen[v.oid] = true
		f, ok := funcs[v.oid]
		reject := func(offset int, reason string) {
			census = append(census, fmt.Sprintf("root=%q path=%q function=%q offset=%d: %s", v.root, v.path, f.signature, offset, reason))
		}
		if !ok {
			reject(0, fmt.Sprintf("unreviewed trigger function oid %d", v.oid))
			continue
		}
		if f.language != "plpgsql" && f.language != "sql" {
			reject(0, "unreviewed callback language: "+f.language)
			continue
		}
		if f.name == "rename_cluster_anchor" {
			reject(0, "dynamic rename must never become trigger-reachable")
		}
		if writes.MatchString(stripComments.ReplaceAllString(f.body, "")) && f.name != "resource_registration_command_apply" {
			reject(0, "unchecked incoming physical writer")
		}
		clean, executes, calls, err := ppTriggerSQLTokens(f.body)
		if err != nil {
			reject(0, "неразобранное тело callback: "+err.Error())
		}
		for _, at := range ppTriggerUnreviewedExecuteOffsets(clean, executes) {
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(f.body)))
			switch {
			case f.language != "plpgsql":
				reject(at, "unreviewed EXECUTE")
			case f.signature == ppNamedGuardSignature && at == 1362 && digest == ppNamedGuardDigest:
				// The query contains this static schema-qualified call inside its SQL string.
				const callee = "_authority_binding_target_coordinates_v1"
				calls = append(calls, ppTriggerCall{name: callee, offset: strings.Index(f.body[at:], callee) + at})
			case f.signature == ppRoleProjectionRowsSignature && at == 921 && digest == ppRoleProjectionRowsDigest:
				// One bounded SELECT FOR UPDATE reads a fixed table from the body's six literals.
			case f.signature == ppWithdrawalStorageSignature && at == 984 && digest == ppWithdrawalStorageDigest,
				f.signature == ppWithdrawalOrderSignature && at == 847 && digest == ppWithdrawalOrderDigest:
				// Each operator revokes privileges on one fixed pg_temp receipt table.
				// The sole format argument is PUBLIC or a quoted role from the table ACL.
			default:
				reject(at, "unreviewed EXECUTE")
			}
		}
		for _, call := range calls {
			for _, oid := range byName[call.name] {
				queue = append(queue, visit{oid, v.root, fmt.Sprintf("%s -> %s@%d", v.path, funcs[oid].signature, call.offset)})
			}
		}
	}
	sort.Strings(census)
	return census
}

// Один проход различает executable tokens, литералы и quoted identifiers.
// dynamic сохраняет строки только для прежней проверки EXECUTE, не для calls.
// Смещения относятся к исходному телу; комментарии заменяются пробелами, чтобы
// прежние одобренные формы проверялись с настоящего начала оператора.
// Незакрытая строка либо комментарий — ошибка, а не доказательство отсутствия SQL.
func ppTriggerSQLTokens(body string) (string, []int, []ppTriggerCall, error) {
	if at := strings.IndexByte(body, 0); at >= 0 {
		return body, nil, nil, fmt.Errorf("нулевой SQL-байт на позиции %d", at)
	}
	clean := []byte(body)
	var executes []int
	var calls []ppTriggerCall
	var previous ppTriggerCall
	var afterUnicodeLiteral bool
	var parens []int
	ident := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
	}
	blank := func(start, end int) {
		for j := start; j < end; j++ {
			if clean[j] != '\n' && clean[j] != '\r' {
				clean[j] = ' '
			}
		}
	}
	for i := 0; i < len(body); {
		start := i
		switch {
		case strings.HasPrefix(body[i:], "--"):
			for i < len(body) && body[i] != '\n' && body[i] != '\r' {
				i++
			}
			blank(start, i)
		case strings.HasPrefix(body[i:], "/*"):
			i += 2
			depth := 1
			for i < len(body) && depth > 0 {
				switch {
				case strings.HasPrefix(body[i:], "/*"):
					depth++
					i += 2
				case strings.HasPrefix(body[i:], "*/"):
					depth--
					i += 2
				default:
					i++
				}
			}
			if depth != 0 {
				return string(clean), executes, calls, fmt.Errorf("незакрытый SQL-комментарий на позиции %d", start)
			}
			blank(start, i)
		case body[i] == '\'' || body[i] == '"':
			unicodeQuote := start >= 2 && strings.EqualFold(body[start-2:start], "u&") && (start == 2 || !ident(body[start-3]))
			if unicodeQuote && body[i] == '"' {
				return string(clean), executes, calls, fmt.Errorf("неподдерживаемая Unicode SQL-кавычка на позиции %d", start-2)
			}
			quote := body[i]
			escaped := quote == '\'' && i > 0 && (body[i-1] == 'E' || body[i-1] == 'e') && (i < 2 || !ident(body[i-2]))
			i++
			closed := false
			for i < len(body) {
				if unicodeQuote && body[i] == '\\' {
					i++
					if i < len(body) && body[i] == '\\' {
						i++
						continue
					}
					width := 4
					if i < len(body) && body[i] == '+' {
						i++
						width = 6
					}
					if i+width > len(body) {
						return string(clean), executes, calls, fmt.Errorf("незавершённый Unicode escape на позиции %d", i)
					}
					n, err := strconv.ParseUint(body[i:i+width], 16, 32)
					if err != nil || n == 0 || !utf8.ValidRune(rune(n)) {
						return string(clean), executes, calls, fmt.Errorf("неподдерживаемый Unicode escape на позиции %d", i)
					}
					i += width
					continue
				}
				if escaped && body[i] == '\\' {
					i += 2
					continue
				}
				if body[i] == quote {
					i++
					if i < len(body) && body[i] == quote {
						i++
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				return string(clean), executes, calls, fmt.Errorf("незакрытая SQL-кавычка на позиции %d", start)
			}
			afterUnicodeLiteral = unicodeQuote
			previous = ppTriggerCall{}
			if quote == '"' {
				if i == start+2 {
					return string(clean), executes, calls, fmt.Errorf("пустой SQL-идентификатор на позиции %d", start)
				}
				previous = ppTriggerCall{name: strings.ReplaceAll(body[start+1:i-1], `""`, `"`), offset: start}
			}
		case body[i] == '$':
			afterUnicodeLiteral = false
			previous = ppTriggerCall{}
			j := i + 1
			for j < len(body) && (body[j] == '_' || body[j] >= 'a' && body[j] <= 'z' || body[j] >= 'A' && body[j] <= 'Z' || body[j] >= 0x80 || j > i+1 && body[j] >= '0' && body[j] <= '9') {
				j++
			}
			if j < len(body) && body[j] == '$' {
				tag := body[i : j+1]
				end := strings.Index(body[j+1:], tag)
				if end < 0 {
					return string(clean), executes, calls, fmt.Errorf("незакрытая dollar-строка на позиции %d", start)
				}
				i = j + 1 + end + len(tag)
			} else {
				i++
			}
		case ident(body[i]):
			for i < len(body) && ident(body[i]) {
				i++
			}
			// PostgreSQL складывает ASCII-регистр unquoted identifiers; UTF-8
			// байты сохраняются, quoted identifiers выше не складываются вообще.
			name := []byte(body[start:i])
			for j, c := range name {
				if c >= 'A' && c <= 'Z' {
					name[j] = c + ('a' - 'A')
				}
			}
			// Custom Unicode escape alphabets need their own lexical proof.
			if afterUnicodeLiteral && string(name) == "uescape" {
				return string(clean), executes, calls, fmt.Errorf("неподдерживаемый UESCAPE на позиции %d", start)
			}
			afterUnicodeLiteral = false
			previous = ppTriggerCall{name: string(name), offset: start}
			if strings.EqualFold(body[start:i], "execute") {
				executes = append(executes, start)
			}
		case body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r' || body[i] == '\f':
			i++
		default:
			afterUnicodeLiteral = false
			if body[i] == '(' {
				if previous.name != "" {
					calls = append(calls, previous)
				}
				parens = append(parens, i)
			} else if body[i] == ')' {
				if len(parens) == 0 {
					return string(clean), executes, calls, fmt.Errorf("лишняя SQL-скобка на позиции %d", start)
				}
				parens = parens[:len(parens)-1]
			}
			previous = ppTriggerCall{}
			if strings.HasPrefix(body[i:], "*/") || body[i] == 0 {
				return string(clean), executes, calls, fmt.Errorf("неожиданный SQL-токен на позиции %d", start)
			}
			i++
		}
	}
	if len(parens) != 0 {
		return string(clean), executes, calls, fmt.Errorf("незакрытая SQL-скобка на позиции %d", parens[len(parens)-1])
	}
	return string(clean), executes, calls, nil
}

func ppTriggerExecuteTokens(body string) (string, []int, error) {
	clean, executes, _, err := ppTriggerSQLTokens(body)
	return clean, executes, err
}

// Одобрение применяется только с начала настоящей executable-лексемы, а не
// с похожего текста внутри литерала. Неизвестный EXECUTE по-прежнему запрещён.
func ppTriggerUnreviewedExecuteOffsets(dynamicBody string, executes []int) []int {
	// Прежние проверенные чтения фиксированных отношений из аргументов
	// триггера сохраняются без расширения. Каждый новый EXECUTE требует ревью.
	dynamicReads := regexp.MustCompile(`(?is)^EXECUTE\s+format\(\s*'(?:SELECT to_jsonb\(t\) FROM kaname\.%I t WHERE t\.id = \$1|SELECT count\(\*\) FROM %I\.%I WHERE %I = \$1 AND id <> \$2)'[^;]*;`)
	// Точное чтение наличия строки в TEMP владельца закреплено телом графа: перед
	// ним проверяются owner, relpersistence=t и relkind=r двух таблиц квитанций.
	// Полный оператор ограничивает format одним name и результат populated:
	// конкатенация либо дополнительные аргументы здесь не разрешаются.
	tempPresenceRead := regexp.MustCompile(`(?is)^EXECUTE\s+format\(\s*'SELECT EXISTS\(SELECT 1 FROM pg_temp\.%I\)'\s*,\s*name\s*\)\s+INTO\s+populated\s*;`)
	var unknown []int
	for _, at := range executes {
		if !dynamicReads.MatchString(dynamicBody[at:]) && !tempPresenceRead.MatchString(dynamicBody[at:]) {
			unknown = append(unknown, at)
		}
	}
	return unknown
}

func ppTriggerHasUnreviewedExecute(body string) (bool, error) {
	clean, executes, err := ppTriggerExecuteTokens(body)
	if err != nil {
		return true, err
	}
	return len(ppTriggerUnreviewedExecuteOffsets(clean, executes)) != 0, nil
}

// Twins проверяют реальные рёбра графа и полный отказ, не текст lexer implementation.
func TestPermanentProjectCommand_TriggerCallGraphLexicalCensus(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		calls      []string
	}{
		{name: "signature_literal", body: `PERFORM '_authority_protocol_enter_contract_v3(text)';`},
		{name: "signature_call", body: `PERFORM _authority_protocol_enter_contract_v3('text');`, calls: []string{"_authority_protocol_enter_contract_v3"}},
		{name: "single_escape_literal", body: `PERFORM 'it''s callee()';`},
		{name: "escape_literal", body: `PERFORM E'it\'s callee()';`},
		{name: "unicode_whitespace", body: `PERFORM U&'\0009\00a0\3000'; PERFORM callee();`, calls: []string{"callee"}},
		{name: "unicode_literal", body: `PERFORM u&'it''s \\ callee() \+000061'; PERFORM callee();`, calls: []string{"callee"}},
		{name: "dollar_literals", body: `PERFORM $$callee()$$, $tag_7$callee()$tag_7$;`},
		{name: "nested_comments", body: "/* callee() /* callee() */ */ -- callee()\nPERFORM 1;"},
		{name: "unquoted_case", body: `PERFORM KANAME.CaLlEe();`, calls: []string{"callee"}},
		{name: "quoted_case", body: `PERFORM "kaname"."CaLlEe"();`, calls: []string{"CaLlEe"}},
		{name: "quoted_escape", body: `PERFORM "odd""callee"();`, calls: []string{`odd"callee`}},
		{name: "comment_before_arguments", body: `PERFORM callee /* nested /* () */ */ ();`, calls: []string{"callee"}},
		{name: "literal_then_call", body: `PERFORM 'callee()', $$callee()$$; PERFORM callee();`, calls: []string{"callee"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, calls, err := ppTriggerSQLTokens(tc.body)
			require.NoError(t, err)
			var names []string
			for _, call := range calls {
				names = append(names, call.name)
				require.GreaterOrEqual(t, call.offset, 0)
				require.Less(t, call.offset, len(tc.body))
			}
			require.Equal(t, tc.calls, names)
		})
	}
	t.Run("literal_does_not_admit_entry_but_real_call_does", func(t *testing.T) {
		funcs := map[uint32]ppTriggerFunction{
			1: {name: "root", signature: "kaname.root()", language: "plpgsql", body: `PERFORM '_authority_protocol_enter_contract_v3(text)';`},
			2: {name: "_authority_protocol_enter_contract_v3", signature: "kaname._authority_protocol_enter_contract_v3(text)", language: "plpgsql", body: `EXECUTE 'REVOKE ALL ON x FROM PUBLIC';`},
		}
		roots := []ppTriggerRoot{{oid: 1, label: "kaname.t/trigger"}}
		require.Empty(t, ppTriggerGraphCensus(funcs, roots))
		root := funcs[1]
		root.body = `PERFORM "kaname"."_authority_protocol_enter_contract_v3"('text');`
		funcs[1] = root
		census := ppTriggerGraphCensus(funcs, roots)
		require.Len(t, census, 1)
		require.Contains(t, census[0], `function="kaname._authority_protocol_enter_contract_v3(text)" offset=0: unreviewed EXECUTE`)
	})
	t.Run("unicode_literal_then_real_execute", func(t *testing.T) {
		body := `PERFORM U&'\0009 EXECUTE ignored()'; EXECUTE 'SELECT 1';`
		_, executes, _, err := ppTriggerSQLTokens(body)
		require.NoError(t, err)
		require.Equal(t, []int{strings.LastIndex(body, "EXECUTE")}, executes)
	})
	t.Run("named_transition_query_and_its_hidden_callee", func(t *testing.T) {
		migration, err := migrations.FS.ReadFile(migrations.RegistryDeliveryFile)
		require.NoError(t, err)
		source := migrations.RegistryDeliveryUpSection(migration, "20261130005000_first_registration_named_target_guard.sql")
		_, definition, ok := strings.Cut(string(source), " AS $changed$")
		require.True(t, ok)
		body, _, ok := strings.Cut(definition, "$changed$;")
		require.True(t, ok)
		guard := ppTriggerFunction{name: "_authority_binding_named_target_changed_v1", body: body, language: "plpgsql", signature: ppNamedGuardSignature}
		callee := ppTriggerFunction{name: "_authority_binding_target_coordinates_v1", body: "SELECT 1", language: "sql", signature: ppNamedCoordinatesSignature}
		verify := func(g, c ppTriggerFunction) []string {
			return ppTriggerGraphCensus(map[uint32]ppTriggerFunction{1: g, 2: c}, []ppTriggerRoot{{oid: 1, label: "named_trigger"}})
		}
		require.Empty(t, verify(guard, callee))
		other := guard
		other.signature = "other._authority_binding_named_target_changed_v1()"
		require.Len(t, verify(other, callee), 1)
		other = guard
		other.body = strings.Replace(body, "FROM new_named_rows", "FROM old_named_rows", 1)
		require.NotEqual(t, body, other.body)
		require.Len(t, verify(other, callee), 1)
		callee.body = "EXECUTE 'SELECT 1';"
		require.Contains(t, strings.Join(verify(guard, callee), "\n"), `function="kaname._authority_binding_target_coordinates_v1(p_target jsonb)" offset=0: unreviewed EXECUTE`)
	})
	t.Run("all_unknown_offsets_and_functions", func(t *testing.T) {
		body := `PERFORM 'EXECUTE hidden()', $q$EXECUTE ignored()$q$; EXECUTE 'SELECT 1'; EXECUTE 'SELECT 2';`
		funcs := map[uint32]ppTriggerFunction{
			1: {name: "root", signature: "kaname.root()", language: "plpgsql", body: `PERFORM child(); PERFORM sibling();`},
			2: {name: "child", signature: "kaname.child()", language: "plpgsql", body: body},
			3: {name: "sibling", signature: "kaname.sibling()", language: "plpgsql", body: `EXECUTE 'SELECT 3';`},
		}
		roots := []ppTriggerRoot{{oid: 1, label: "z/root"}, {oid: 1, label: "a/root"}}
		census := ppTriggerGraphCensus(funcs, roots)
		expected := []string{
			fmt.Sprintf(`root="a/root" path="kaname.root() -> kaname.child()@8" function="kaname.child()" offset=%d: unreviewed EXECUTE`, strings.Index(body, "EXECUTE 'SELECT 1'")),
			fmt.Sprintf(`root="a/root" path="kaname.root() -> kaname.child()@8" function="kaname.child()" offset=%d: unreviewed EXECUTE`, strings.Index(body, "EXECUTE 'SELECT 2'")),
			`root="a/root" path="kaname.root() -> kaname.sibling()@25" function="kaname.sibling()" offset=0: unreviewed EXECUTE`,
		}
		require.Equal(t, expected, census)
		require.Equal(t, census, ppTriggerGraphCensus(funcs, []ppTriggerRoot{roots[1], roots[0]}))
	})
	for _, tc := range []struct{ name, body string }{
		{"unterminated_single", `PERFORM 'callee()`},
		{"unterminated_escape", `PERFORM E'tail\`},
		{"unterminated_identifier", `PERFORM "callee`},
		{"unterminated_dollar", `PERFORM $q$callee()`},
		{"unterminated_comment", `/* outer /* inner */`},
		{"unclosed_parenthesis", `PERFORM callee(`},
		{"extra_parenthesis", `PERFORM callee())`},
		{"empty_identifier", `PERFORM ""()`},
		{"nul_literal", "PERFORM 'bad\x00literal';"},
		{"unterminated_unicode_string", `PERFORM U&'\0041`},
		{"invalid_unicode_hex", `PERFORM U&'\00X1'`},
		{"short_unicode_escape", `PERFORM U&'\01'; PERFORM callee()`},
		{"unicode_surrogate", `PERFORM U&'\D800'`},
		{"unicode_out_of_range", `PERFORM U&'\+110000'`},
		{"unicode_zero", `PERFORM U&'\0000'`},
		{"unicode_custom_escape", `PERFORM U&'!0041' /* modifier */ UESCAPE '!'`},
		{"unsupported_unicode_identifier", `PERFORM U&"c\0061llee"()`},
	} {
		t.Run("malformed_"+tc.name, func(t *testing.T) {
			_, _, _, err := ppTriggerSQLTokens(tc.body)
			require.Error(t, err)
			census := ppTriggerGraphCensus(map[uint32]ppTriggerFunction{
				1: {name: "root", signature: "kaname.root()", language: "plpgsql", body: tc.body},
			}, []ppTriggerRoot{{oid: 1, label: "kaname.t/trigger"}})
			require.NotEmpty(t, census)
			require.Contains(t, strings.Join(census, "\n"), "неразобранное тело callback")
		})
	}
}
