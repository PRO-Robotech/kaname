// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// Только добавочная материализация уже существующей выдачи в холодном census-мире.
// Координаты выводятся до чтения AFTER; время допускается лишь от проверенного producer.
var rid11BindingSchemas = map[string][]string{
	"access_binding_target_members": strings.Fields("binding_id object_type object_id verification_status created_at updated_at role_id rule_fp live"),
	"access_binding_emitted_tuples": strings.Fields("binding_id fga_user relation object source member_object_type member_object_id"),
	"fga_outbox":                    strings.Fields("id event_type payload created_at"),
	"relation_fact":                 strings.Fields("object_type object_id relation subject source_version created_at condition_name condition_params"),
}

type rid11BindingRestorePlan struct {
	PremiseReason        string `json:"-"`
	Policy               rid03DeltaPolicy
	Desired              map[rid03Member][]rid03Tuple
	RetiredLegacyBinding string
	FirstOwnerScopes     map[string]string
}
type rid11BindingRestoreProof struct {
	Enabled                 bool `json:"enabled"`
	Lower, Upper            time.Time
	Members                 []rid03Member                `json:"members"`
	Tuples                  []rid03EvidenceTuple         `json:"expectedTupleUnion"`
	Producers               []rid03ProducerEvidence      `json:"producers"`
	Facts                   []rid03FactEvidence          `json:"facts"`
	ExpectedMaterialization string                       `json:"expectedMaterialization"`
	DesiredMemberCount      int                          `json:"beforeDerivedDesiredMemberCount"`
	DesiredMemberSHA256     string                       `json:"beforeDerivedDesiredMemberSHA256"`
	NewRowCounts            map[string]int               `json:"actualNewRowCounts"`
	Raw                     map[string][]rid09PrimaryRow `json:"-"`
}
type rid11BindingObject struct{ Type, ID, Account string }

// Представление четырёх закрытых таблиц должно совпасть с самостоятельным
// перепись всего SQL. jsonb сортирует ключи по длине, затем по байтам; пробелы значимы.
func rid11BindingJSONB(value any) (string, bool) {
	switch v := value.(type) {
	case nil:
		return "null", true
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	case json.Number:
		return string(v), true
	case string:
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		if enc.Encode(v) != nil {
			return "", false
		}
		return strings.TrimSuffix(out.String(), "\n"), true
	case []any:
		parts := []string{}
		for _, item := range v {
			x, ok := rid11BindingJSONB(item)
			if !ok {
				return "", false
			}
			parts = append(parts, x)
		}
		return "[" + strings.Join(parts, ", ") + "]", true
	case map[string]any:
		keys := []string{}
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if len(keys[i]) != len(keys[j]) {
				return len(keys[i]) < len(keys[j])
			}
			return keys[i] < keys[j]
		})
		parts := []string{}
		for _, k := range keys {
			key, ok := rid11BindingJSONB(k)
			if !ok {
				return "", false
			}
			val, ok := rid11BindingJSONB(v[k])
			if !ok {
				return "", false
			}
			parts = append(parts, key+": "+val)
		}
		return "{" + strings.Join(parts, ", ") + "}", true
	default:
		return "", false
	}
}
func rid11BindingWholeHashes(rows []rid09PrimaryRow) ([]string, bool) {
	out := []string{}
	for _, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			return nil, false
		}
		value, ok := rid11CoordinateDecode(encoded)
		if !ok {
			return nil, false
		}
		text, ok := rid11BindingJSONB(value)
		if !ok {
			return nil, false
		}
		sum := sha256.Sum256([]byte(text))
		out = append(out, hex.EncodeToString(sum[:]))
	}
	sort.Strings(out)
	return out, true
}

func rid11BindingMember(r rid09PrimaryRow) rid03Member {
	return rid03Member{rid03S(r, "binding_id"), rid03S(r, "role_id"), rid03S(r, "rule_fp"), rid03S(r, "object_type"), rid03S(r, "object_id")}
}
func rid11BindingUnique(raw map[string][]rid09PrimaryRow, table string) bool {
	rows, ok := raw[table]
	if !ok {
		return false
	}
	seen := map[string]bool{}
	for _, r := range rows {
		k, valid := rid11CoordinateKey(table, r)
		if !valid || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func rid11BindingIndex(raw map[string][]rid09PrimaryRow, table string) (map[string]rid09PrimaryRow, bool) {
	if !rid11BindingUnique(raw, table) {
		return nil, false
	}
	out := map[string]rid09PrimaryRow{}
	for _, r := range raw[table] {
		id := rid03S(r, "id")
		if !rid11CoordinateID.MatchString(id) {
			return nil, false
		}
		out[id] = r
	}
	return out, true
}

// Закрытый профиль: канонические IAM-строки, пустое внешнее зеркало; неподдержанный
// профиль не получает более широкого допуска. У пользователя account — из memberships.
func rid11BindingInventory(raw map[string][]rid09PrimaryRow) ([]rid11BindingObject, bool) {
	for _, table := range []string{"resource_mirror", "resource_parent_edge", "grant_delegations"} {
		r, ok := raw[table]
		if !ok || len(r) != 0 {
			return nil, false
		}
	}
	accounts, ok := rid11BindingIndex(raw, "accounts")
	if !ok || len(accounts) == 0 {
		return nil, false
	}
	projects, ok := rid11BindingIndex(raw, "projects")
	if !ok {
		return nil, false
	}
	out := []rid11BindingObject{}
	seen := map[rid11BindingObject]bool{}
	add := func(typ, id, account string) bool {
		o := rid11BindingObject{typ, id, account}
		if !rid11CoordinateID.MatchString(id) || seen[o] {
			return false
		}
		if account != "" {
			if _, ok := accounts[account]; !ok {
				return false
			}
		}
		seen[o] = true
		out = append(out, o)
		return true
	}
	for _, table := range []string{"accounts", "projects", "groups", "service_accounts", "roles", "access_bindings", "users"} {
		if !rid11BindingUnique(raw, table) {
			return nil, false
		}
		for _, r := range raw[table] {
			id := rid03S(r, "id")
			account := ""
			typ := map[string]string{"accounts": "iam.account", "projects": "iam.project", "groups": "iam.group", "service_accounts": "iam.serviceAccount", "roles": "iam.role", "access_bindings": "iam.accessBinding", "users": "iam.user"}[table]
			switch table {
			case "accounts":
				account = id
			case "projects", "groups", "service_accounts":
				var valid bool
				account, valid = rid03Cell[string](r, "account_id")
				if !valid || account == "" {
					return nil, false
				}
			case "roles":
				// Жизненный цикл целевой роли IAM не фильтрует нативную ведомость.
				// Признак live роли, выдающей права, отдельно проверяется при построении плана.
				_, valid := rid03Cell[bool](r, "live")
				if !valid {
					return nil, false
				}
				account = rid03S(r, "account_id")
				project := rid03S(r, "project_id")
				if project != "" {
					p, exists := projects[project]
					if !exists {
						return nil, false
					}
					pa := rid03S(p, "account_id")
					if account != "" && account != pa {
						return nil, false
					}
					account = pa
				}
			case "access_bindings":
				switch rid03S(r, "resource_type") {
				case "account":
					account = rid03S(r, "resource_id")
				case "project":
					p, exists := projects[rid03S(r, "resource_id")]
					if !exists {
						return nil, false
					}
					account = rid03S(p, "account_id")
				case "cluster":
				default:
					return nil, false
				}
			case "users":
				memberships, exists := raw["memberships"]
				if !exists {
					return nil, false
				}
				for _, m := range memberships {
					if rid03S(m, "user_id") == id {
						if !add(typ, id, rid03S(m, "account_id")) {
							return nil, false
						}
					}
				}
				continue
			}
			if !add(typ, id, account) {
				return nil, false
			}
		}
	}
	return out, true
}

func rid11BindingTuples(facts *catalog.Facts, policy domain.RulePolicy, sel domain.RuleSelector, subject, typ, id string) ([]rid03Tuple, bool) {
	model, ok := facts.FGAObjectType(typ)
	if !ok || !rid11CoordinateToken.MatchString(model) {
		return nil, false
	}
	verbs := facts.VerbsOfType(model)
	if len(verbs) == 0 {
		verbs = facts.CommonVerbVocabulary()
	}
	authored := []string{}
	for _, verb := range sel.Verbs {
		if _, container := facts.ContainerVerb(typ, verb); !container {
			authored = append(authored, verb)
		}
	}
	if len(authored) == 0 {
		return nil, false
	}
	grants := facts.GrantedVerbs(model, authored, verbs, policy)
	_, tier := domain.ResolveVerbsAndTier(authored, verbs)
	out := []rid03Tuple{}
	for _, v := range grants {
		out = append(out, rid03Tuple{subject, "v_" + v, model, id})
	}
	if tier != "" {
		out = append(out, rid03Tuple{subject, tier, model, id})
	}
	return out, len(out) > 0
}

// Допуск относится только к исторической owned-выдаче из миграции
// 20261102130000_registration_account_writer_assignments.sql. Имена текущей
// группы могут меняться; происхождение берётся из сохранённой identity, а якорь
// кластера — из единственной строки clusters, как в cluster_anchor().
// Обе служебные таблицы уже входят в полный RR-снимок; новых запросов нет.
func rid11RetiredLegacyHistory(a rid03NewmanSnapshot) (string, bool) {
	identities, hasIdentity := a.Raw["registration_legacy_cluster_writer_identity"]
	switches, hasSwitch := a.Raw["registration_account_writer_switch"]
	if !hasIdentity && !hasSwitch {
		// Старые чистые примеры без retirement сохраняют прежний ACTIVE-only путь.
		return "", true
	}
	if !hasIdentity || !hasSwitch || len(identities) != 1 || len(switches) != 1 {
		return "", false
	}
	i, sw := identities[0], switches[0]
	if !rid03Columns(i, "singleton account_id group_id cluster_id original_binding_id original_seed_name granted_relation") || !rid03Columns(sw, "singleton switched_at disabled_modules cluster_writer_retired_at") {
		return "", false
	}
	// Эти координаты взяты из исходной миграции, не из неуспешного запуска.
	if !rid03SameCell(i, "singleton", true) || rid03S(i, "account_id") != "acc1a18042d81fb438d6" || rid03S(i, "group_id") != "grp258e6bbe9bbe45568" || rid03S(i, "original_binding_id") != "acb9e920fb038c7e4f74" || rid03S(i, "original_seed_name") != "module-relation-writers" || rid03S(i, "granted_relation") != "fga_writer" || !rid03SameCell(sw, "singleton", true) || !rid03SameCell(sw, "disabled_modules", []any{}) {
		return "", false
	}
	// Полные строки authority и их связи должны совпадать с независимым SQL hash census.
	for _, table := range []string{"registration_legacy_cluster_writer_identity", "registration_account_writer_switch", "clusters", "accounts", "groups", "access_bindings", "access_binding_subjects", "access_binding_emitted_tuples"} {
		rows, exists := a.Raw[table]
		whole, recorded := a.Whole.Delivery[table]
		hashes, ok := rid11BindingWholeHashes(rows)
		if !exists || !recorded || !ok || !reflect.DeepEqual(hashes, whole.Rows) {
			return "", false
		}
		for _, row := range rows {
			if !rid11RestoreKeys(row, whole.Columns) {
				return "", false
			}
		}
	}
	clusters := a.Raw["clusters"]
	if len(clusters) != 1 || rid03S(i, "cluster_id") == "" || rid03S(clusters[0], "id") != rid03S(i, "cluster_id") {
		return "", false
	}
	accounts, ok := rid11BindingIndex(a.Raw, "accounts")
	if !ok {
		return "", false
	}
	if _, exists := accounts[rid03S(i, "account_id")]; !exists {
		return "", false
	}
	groups, ok := rid11BindingIndex(a.Raw, "groups")
	if !ok || rid03S(groups[rid03S(i, "group_id")], "account_id") != rid03S(i, "account_id") {
		return "", false
	}
	bindings, ok := rid11BindingIndex(a.Raw, "access_bindings")
	if !ok {
		return "", false
	}
	// original_binding_id хранит lineage; текущее владение, как в SQL predicate,
	// определяется immutable assignment, а не обязательным совпадением ID строки.
	owned := []rid09PrimaryRow{}
	for _, row := range bindings {
		if rid03SameCell(row, "is_system", true) && rid03S(row, "subject_type") == "group" && rid03S(row, "resource_type") == "cluster" && rid03SameCell(row, "role_id", nil) && rid03S(row, "subject_id") == rid03S(i, "group_id") && rid03S(row, "resource_id") == rid03S(i, "cluster_id") && rid03S(row, "granted_relation") == rid03S(i, "granted_relation") {
			owned = append(owned, row)
		}
	}
	if len(owned) != 1 {
		return "", false
	}
	binding := owned[0]
	id := rid03S(binding, "id")
	if rid03S(binding, "status") != "REVOKED" || !rid03SameCell(binding, "is_system", true) || !rid03SameCell(binding, "role_id", nil) || rid03S(binding, "subject_type") != "group" || rid03S(binding, "subject_id") != rid03S(i, "group_id") || rid03S(binding, "resource_type") != "cluster" || rid03S(binding, "resource_id") != rid03S(i, "cluster_id") || rid03S(binding, "granted_relation") != rid03S(i, "granted_relation") || !rid03SameCell(binding, "scope", domain.ScopeCluster) || !rid03SameCell(binding, "deletion_protection", false) || rid03S(binding, "revoked_by_user_id") != "system:registration-account-writers" || rid03S(binding, "revocation_reason") != "REVOKE" || !rid03SameCell(binding, "target", map[string]any{"allInScope": true}) || rid03S(binding, "target_digest") != (domain.AccessTarget{AllInScope: true}).Digest() {
		return "", false
	}
	for _, key := range []string{"expires_at", "narrowed_at", "delegation_id"} {
		if !rid03SameCell(binding, key, nil) {
			return "", false
		}
	}
	created, cOK := rid03Cell[time.Time](binding, "created_at")
	revoked, rOK := rid03Cell[time.Time](binding, "revoked_at")
	switched, sOK := rid03Cell[time.Time](sw, "switched_at")
	retired, tOK := rid03Cell[time.Time](sw, "cluster_writer_retired_at")
	if !cOK || !rOK || !sOK || !tOK || created.IsZero() || revoked.IsZero() || switched.IsZero() || retired.IsZero() || a.Whole.PrimaryStartedAt.IsZero() || created.After(revoked) || switched.After(revoked) || revoked.After(retired) || retired.After(a.Whole.PrimaryStartedAt) {
		return "", false
	}
	subjects := []rid09PrimaryRow{}
	for _, row := range a.Raw["access_binding_subjects"] {
		if rid03S(row, "binding_id") == id {
			subjects = append(subjects, row)
		}
	}
	if len(subjects) != 1 || !rid03Columns(subjects[0], "binding_id subject_type subject_id ordinal resource_type resource_id") || !rid03SameCell(subjects[0], "ordinal", 0) || rid03S(subjects[0], "subject_type") != "group" || rid03S(subjects[0], "subject_id") != rid03S(i, "group_id") || rid03S(subjects[0], "resource_type") != "cluster" || rid03S(subjects[0], "resource_id") != rid03S(i, "cluster_id") {
		return "", false
	}
	for _, row := range a.Raw["access_binding_target_members"] {
		if rid03S(row, "binding_id") == id {
			return "", false
		}
	}
	ledger := []rid09PrimaryRow{}
	for _, row := range a.Raw["access_binding_emitted_tuples"] {
		if rid03S(row, "binding_id") == id {
			ledger = append(ledger, row)
		}
	}
	if len(ledger) != 1 || !rid03Columns(ledger[0], "binding_id fga_user relation object source member_object_type member_object_id") || rid03S(ledger[0], "source") != "binding" || rid03S(ledger[0], "fga_user") != "group:"+rid03S(i, "group_id")+"#member" || rid03S(ledger[0], "relation") != "fga_writer" || rid03S(ledger[0], "object") != "cluster:"+rid03S(i, "cluster_id") || !rid03SameCell(ledger[0], "member_object_type", "") || !rid03SameCell(ledger[0], "member_object_id", "") {
		return "", false
	}
	// Исторический ledger не является действующим правом. Даже неизменный
	// остаток blanket-факта не может получить допуск вместе с retirement.
	for _, row := range a.Raw["relation_fact"] {
		if rid03S(row, "subject") == "group:"+rid03S(i, "group_id")+"#member" && rid03S(row, "relation") == "fga_writer" && rid03S(row, "object_type") == "cluster" && rid03S(row, "object_id") == rid03S(i, "cluster_id") {
			return "", false
		}
	}
	return id, true
}

func rid11BuildBindingRestore(a rid03NewmanSnapshot, facts *catalog.Facts, upper time.Time) (rid11BindingRestorePlan, bool) {
	p := rid11BindingRestorePlan{Desired: map[rid03Member][]rid03Tuple{}, FirstOwnerScopes: map[string]string{}, Policy: rid03DeltaPolicy{Path: "/iam/v1/accessBindings", Start: a.Whole.PrimaryFinishedAt, End: upper, Members: map[rid03Member]bool{}, Ledger: map[rid03Ledger]bool{}, Tuples: map[rid03Tuple]bool{}, DirectTuples: map[rid03Tuple]bool{}}}
	// Только закрытые коды стадий; содержимое BEFORE не попадает в диагностику.
	fail := func(reason string) (rid11BindingRestorePlan, bool) {
		p.PremiseReason = reason
		return p, false
	}
	addMaterialization := func(member rid03Member, tuples []rid03Tuple) {
		p.Policy.Members[member] = true
		for _, tuple := range tuples {
			p.Policy.Ledger[rid03Ledger{member.Binding, "member", member.Type, member.ID, tuple}] = true
			p.Policy.Tuples[tuple] = true
			if !strings.HasPrefix(tuple.Relation, "v_") {
				p.Policy.DirectTuples[tuple] = true
			}
		}
	}
	if facts == nil || p.Policy.Start.IsZero() || upper.Before(p.Policy.Start) {
		return fail("budget-or-facts")
	}
	retired, valid := rid11RetiredLegacyHistory(a)
	if !valid {
		return fail("retired-history")
	}
	p.RetiredLegacyBinding = retired
	objects, ok := rid11BindingInventory(a.Raw)
	if !ok {
		return fail("inventory")
	}
	roles, ok := rid11BindingIndex(a.Raw, "roles")
	if !ok {
		return fail("role-index")
	}
	users, ok := rid11BindingIndex(a.Raw, "users")
	if !ok {
		return fail("user-index")
	}
	if len(a.Raw["access_binding_subjects"]) != len(a.Raw["access_bindings"]) || !rid11BindingUnique(a.Raw, "access_binding_subjects") {
		return fail("subject-census")
	}
	if !rid11BindingUnique(a.Raw, "access_binding_target_members") {
		return fail("member-census")
	}
	accountOwners := map[string]string{}
	for _, account := range a.Raw["accounts"] {
		accountOwners[rid03S(account, "id")] = rid03S(account, "owner_user_id")
	}
	activeMemberships := map[[2]string]bool{}
	for _, member := range a.Raw["memberships"] {
		if rid03S(member, "state") == "ACTIVE" {
			activeMemberships[[2]string{rid03S(member, "account_id"), rid03S(member, "user_id")}] = true
		}
	}
	unconditionalFacts := map[rid03Tuple]bool{}
	for _, fact := range a.Raw["relation_fact"] {
		if rid03SameCell(fact, "condition_name", "") && rid03SameCell(fact, "condition_params", map[string]string{}) {
			unconditionalFacts[rid03Tuple{rid03S(fact, "subject"), rid03S(fact, "relation"), rid03S(fact, "object_type"), rid03S(fact, "object_id")}] = true
		}
	}
	materialized := map[string]bool{}
	oldMembers := map[rid03Member]rid09PrimaryRow{}
	for _, r := range a.Raw["access_binding_target_members"] {
		m := rid11BindingMember(r)
		if _, ok := oldMembers[m]; ok {
			return fail("duplicate-member")
		}
		created, cok := rid03Cell[time.Time](r, "created_at")
		updated, uok := rid03Cell[time.Time](r, "updated_at")
		if !cok || !uok || created.IsZero() {
			return fail("member-clock-invalid")
		}
		if updated.Before(created) {
			return fail("member-clock-reversed")
		}
		if updated.After(p.Policy.Start) {
			return fail("member-clock-after-finish")
		}
		oldMembers[m] = r
		materialized[m.Binding] = true
	}
	for _, r := range a.Raw["access_binding_emitted_tuples"] {
		if rid03S(r, "source") == "member" {
			materialized[rid03S(r, "binding_id")] = true
		}
	}
	for _, binding := range a.Raw["access_bindings"] {
		id := rid03S(binding, "id")
		roleID := rid03S(binding, "role_id")
		if id == p.RetiredLegacyBinding {
			// История проверена целиком; она не порождает Desired или новые права.
			continue
		}
		if rid03S(binding, "status") != "ACTIVE" || !rid03SameCell(binding, "revoked_at", nil) {
			return fail("binding-status")
		}
		for _, k := range []string{"expires_at", "narrowed_at", "delegation_id"} {
			if !rid03SameCell(binding, k, nil) {
				return fail("binding-lifecycle")
			}
		}
		subjects := []rid09PrimaryRow{}
		for _, s := range a.Raw["access_binding_subjects"] {
			if rid03S(s, "binding_id") == id {
				subjects = append(subjects, s)
			}
		}
		if len(subjects) != 1 || rid03S(subjects[0], "subject_type") != rid03S(binding, "subject_type") || rid03S(subjects[0], "subject_id") != rid03S(binding, "subject_id") || !rid03SameCell(subjects[0], "ordinal", 0) || rid03S(subjects[0], "resource_type") != rid03S(binding, "resource_type") || rid03S(subjects[0], "resource_id") != rid03S(binding, "resource_id") {
			return fail("binding-subject")
		}
		if roleID == "" {
			if !rid03SameCell(binding, "role_id", nil) || rid03S(binding, "resource_type") != "cluster" || !rid03SameCell(binding, "is_system", true) {
				return fail("roleless-binding")
			}
			continue
		}
		role, exists := roles[roleID]
		if !exists || !rid03SameCell(role, "live", true) {
			return fail("role-live")
		}
		rules, err := domain.DecodeRules(role["rules"])
		if err != nil {
			return fail("role-rules")
		}
		system, valid := rid03Cell[bool](role, "is_system")
		if !valid {
			return fail("role-policy")
		}
		policy := domain.PolicyOfRole(system, rid03S(role, "owner_module"))
		scope, valid := rid03Cell[domain.Scope](binding, "scope")
		if !valid {
			return fail("binding-scope")
		}
		sels := facts.GrantSelectors(rules.MaterializingSelectorsInScope(scope), policy)
		for _, sel := range sels {
			iam := false
			for _, typ := range sel.ObjectTypes {
				if strings.HasPrefix(typ, "iam.") {
					iam = true
				}
			}
			// При пустом зеркале ни прямой, ни вложенный внешний selector не имеет объектов.
			if !iam {
				continue
			}
			if rid03S(binding, "resource_type") != "account" || scope != domain.ScopeAccount || !rid03SameCell(binding, "target", map[string]any{"allInScope": true}) || rid03S(binding, "target_digest") != (domain.AccessTarget{AllInScope: true}).Digest() {
				return fail("iam-target")
			}
			if sel.Arm != domain.ArmAnchor || sel.Container != nil || sel.CreatedBySubject || len(sel.MatchLabels) > 0 || len(sel.ResourceNames) > 0 {
				return fail("iam-selector")
			}
			if rid03S(subjects[0], "subject_type") != "user" {
				return fail("subject-type")
			}
			subjectID := rid03S(subjects[0], "subject_id")
			user, exists := users[subjectID]
			if !exists {
				return fail("subject-user")
			}
			subject := domain.FGASubjectRef("user", subjectID)
			if subject == "user:" {
				return fail("subject-reference")
			}
			account := rid03S(binding, "resource_id")
			if account == "" {
				return fail("account-reference")
			}
			// Первая материализация допустима для исходной канонической выдачи
			// владельцу, у которой ещё нет ни member, ни ведомости member.
			verifiedAt, verified := rid03Cell[time.Time](user, "email_verified_at")
			firstOwnerMaterialization := !materialized[id] && system && roleID == domain.OwnerRoleID &&
				rid03SameCell(binding, "deletion_protection", true) && accountOwners[account] == subjectID &&
				rid03S(binding, "granted_by_user_id") == "system" &&
				activeMemberships[[2]string{account, subjectID}] && rid03S(user, "invite_status") == "ACTIVE" &&
				verified && !verifiedAt.IsZero() &&
				unconditionalFacts[rid03Tuple{subject, "owner", "account", account}] &&
				unconditionalFacts[rid03Tuple{"account:" + account, "account", "iam_access_binding", id}]
			if firstOwnerMaterialization {
				p.FirstOwnerScopes[id] = account
			}
			for _, o := range objects {
				if o.Account != account || !rid03Has(sel.ObjectTypes, o.Type) {
					continue
				}
				tuples, valid := rid11BindingTuples(facts, policy, sel, subject, o.Type, o.ID)
				if !valid {
					return fail("desired-tuples")
				}
				m := rid03Member{id, roleID, sel.RuleFP, o.Type, o.ID}
				if _, dup := p.Desired[m]; dup {
					return fail("duplicate-desired")
				}
				p.Desired[m] = tuples
				if old, exists := oldMembers[m]; exists {
					if rid03S(old, "verification_status") != "ACTIVE" || !rid03SameCell(old, "live", true) {
						return fail("old-member-state")
					}
					continue
				}
				// Для уже сведённой выдачи холодная поставка добавляет только SA и группы.
				ownerObject := firstOwnerMaterialization && (o.Type == "iam.account" && o.ID == account ||
					o.Type == "iam.user" && o.ID == subjectID || o.Type == "iam.accessBinding" && o.ID == id)
				if !ownerObject && o.Type != "iam.serviceAccount" && o.Type != "iam.group" {
					return fail("missing-object-type")
				}
				addMaterialization(m, tuples)
			}
			sm := rid03Member{id, roleID, "scope_self", "iam.account", account}
			old, exists := oldMembers[sm]
			if (exists && (rid03S(old, "verification_status") != "ACTIVE" || !rid03SameCell(old, "live", true))) ||
				(!exists && !firstOwnerMaterialization) {
				return fail("scope-self-member")
			}
			scopeVerbs := facts.VerbsOfType("account")
			if len(scopeVerbs) == 0 {
				scopeVerbs = facts.AllVerbVocabulary()
			}
			authored := rules.ScopeSelfVerbs("account", scopeVerbs)
			_, tier := domain.ResolveVerbsAndTier(authored, scopeVerbs)
			scopeTuples := []rid03Tuple{}
			if len(facts.VerbsOfType("account")) > 0 {
				for _, verb := range authored {
					if domain.IsVerbOfType(verb, scopeVerbs) {
						scopeTuples = append(scopeTuples, rid03Tuple{subject, "v_" + domain.NormalizeVerb(verb), "account", account})
					}
				}
			}
			if tier != "" {
				scopeTuples = append(scopeTuples, rid03Tuple{subject, tier, "account", account})
			}
			if len(scopeTuples) == 0 {
				return fail("scope-self-tuples")
			}
			p.Desired[sm] = scopeTuples
			if !exists {
				addMaterialization(sm, scopeTuples)
			}
		}
	}
	// Прежний ACTIVE-состав также должен быть желаемым: иначе неизменность
	// устаревшего права не является законным результатом обычного reconcile.
	expectedOld := map[rid03Ledger]bool{}
	for member, row := range oldMembers {
		tuples, exists := p.Desired[member]
		if !exists || rid03S(row, "verification_status") != "ACTIVE" || !rid03SameCell(row, "live", true) {
			return fail("old-member-desired")
		}
		for _, tuple := range tuples {
			expectedOld[rid03Ledger{member.Binding, "member", member.Type, member.ID, tuple}] = true
		}
	}
	actualOld := map[rid03Ledger]bool{}
	for _, r := range a.Raw["access_binding_emitted_tuples"] {
		if rid03S(r, "source") == "binding" {
			continue
		}
		if !rid03Columns(r, "binding_id fga_user relation object source member_object_type member_object_id") || rid03S(r, "source") != "member" {
			return fail("ledger-shape")
		}
		object := strings.SplitN(rid03S(r, "object"), ":", 2)
		if len(object) != 2 {
			return fail("ledger-object")
		}
		key := rid03Ledger{rid03S(r, "binding_id"), "member", rid03S(r, "member_object_type"), rid03S(r, "member_object_id"), rid03Tuple{rid03S(r, "fga_user"), rid03S(r, "relation"), object[0], object[1]}}
		if actualOld[key] {
			return fail("duplicate-ledger")
		}
		actualOld[key] = true
	}
	if !reflect.DeepEqual(expectedOld, actualOld) {
		return fail("ledger-census")
	}
	return p, true
}

// Порядок jsonb::text для строк членов: все ключи фиксированы, скаляры сохраняют
// исходные байты PostgreSQL. Не сортируем по AFTER-идентификаторам или digest.
func rid11BindingSortMembers(rows []rid09PrimaryRow) []rid09PrimaryRow {
	out := append([]rid09PrimaryRow{}, rows...)
	keys := append([]string(nil), rid11BindingSchemas["access_binding_target_members"]...)
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return keys[i] < keys[j]
	})
	sort.SliceStable(out, func(i, j int) bool {
		for _, k := range keys {
			a, b := string(out[i][k]), string(out[j][k])
			if a != b {
				return a < b
			}
		}
		return false
	})
	return out
}
func rid11BindingProjection(a rid03NewmanSnapshot, members []rid09PrimaryRow) (rid09NewmanProjection, bool) {
	expected := a.Projection
	if a.Projection.Materialization != rid03EvidenceHash(a.Raw["access_binding_target_members"]) {
		return expected, false
	}
	expected.Materialization = rid03EvidenceHash(rid11BindingSortMembers(members))
	expected.Bindings = []map[string]any{}
	for _, g := range a.Projection.Bindings {
		id, ok := g["id"].(string)
		if !ok || id == "" {
			return expected, false
		}
		oldTime, newTime := time.Time{}, time.Time{}
		for _, side := range []struct {
			rows   []rid09PrimaryRow
			latest *time.Time
		}{{a.Raw["access_binding_target_members"], &oldTime}, {members, &newTime}} {
			for _, r := range side.rows {
				if rid03S(r, "binding_id") != id || rid03S(r, "verification_status") != "ACTIVE" {
					continue
				}
				at, valid := rid03Cell[time.Time](r, "updated_at")
				if !valid || at.IsZero() {
					return expected, false
				}
				if at.After(*side.latest) {
					*side.latest = at
				}
			}
		}
		oldValue, ok := rid05CanonicalMaterializedAt(oldTime)
		if !ok || !reflect.DeepEqual(g["materializedAt"], oldValue) {
			return expected, false
		}
		value, ok := rid05CanonicalMaterializedAt(newTime)
		if !ok {
			return expected, false
		}
		copy := map[string]any{}
		for k, v := range g {
			copy[k] = v
		}
		copy["materializedAt"] = value
		expected.Bindings = append(expected.Bindings, copy)
	}
	return expected, true
}

// Проверка четырёх таблиц сначала полностью сохраняет старые строки, затем
// устанавливает происхождение clocks и лишь после этого допускает физические facts.
func rid11ValidateBindingRestore(a, b rid03NewmanSnapshot, p rid11BindingRestorePlan) (rid11BindingRestoreProof, bool) {
	proof := rid11BindingRestoreProof{Enabled: true, Lower: p.Policy.Start, Upper: p.Policy.End, Raw: map[string][]rid09PrimaryRow{}, Members: []rid03Member{}, Producers: []rid03ProducerEvidence{}, Facts: []rid03FactEvidence{}}
	if p.RetiredLegacyBinding != "" {
		id, valid := rid11RetiredLegacyHistory(a)
		afterID, afterValid := rid11RetiredLegacyHistory(b)
		if !valid || !afterValid || id != p.RetiredLegacyBinding || afterID != id {
			return proof, false
		}
		// Неизменность истории требуется также при отдельной проверке binding proof.
		for _, table := range []string{"registration_legacy_cluster_writer_identity", "registration_account_writer_switch", "clusters", "access_bindings", "access_binding_subjects"} {
			if !rid11RestoreRowsEqual(a.Raw[table], b.Raw[table]) {
				return proof, false
			}
		}
	}
	fresh := map[string][]rid09PrimaryRow{}
	for table, keys := range rid11BindingSchemas {
		for _, s := range []rid03NewmanSnapshot{a, b} {
			if !rid11BindingUnique(s.Raw, table) {
				return proof, false
			}
			whole, ok := s.Whole.Delivery[table]
			if !ok || len(whole.Rows) != len(s.Raw[table]) {
				return proof, false
			}
			hashes, valid := rid11BindingWholeHashes(s.Raw[table])
			if !valid || !reflect.DeepEqual(hashes, whole.Rows) {
				return proof, false
			}
			cols := append([]string(nil), whole.Columns...)
			want := append([]string(nil), keys...)
			sort.Strings(cols)
			sort.Strings(want)
			if !reflect.DeepEqual(cols, want) {
				return proof, false
			}
			for _, row := range s.Raw[table] {
				if !rid11RestoreKeys(row, keys) {
					return proof, false
				}
			}
		}
		rows, ok := rid03NewEvidenceRows(a.Raw[table], b.Raw[table])
		if !ok {
			return proof, false
		}
		fresh[table] = rows
	}
	if !p.Policy.bindProducers(fresh["fga_outbox"]) {
		return proof, false
	}
	// Одинаковый первичный ключ с иными полями не может спрятаться за новым производителем.
	for _, r := range fresh["fga_outbox"] {
		_, tuples, ok := p.Policy.producer(r)
		if !ok {
			return proof, false
		}
		at, _ := rid03Cell[time.Time](r, "created_at")
		id, _ := rid03Cell[int64](r, "id")
		payload := rid09PrimaryRow{}
		if json.Unmarshal(r["payload"], &payload) != nil {
			return proof, false
		}
		ts := []rid03EvidenceTuple{}
		for _, tuple := range tuples {
			ts = append(ts, rid03EvidenceTupleOf(tuple))
		}
		proof.Producers = append(proof.Producers, rid03ProducerEvidence{ID: id, Event: "fga.tuple.write", CreatedAt: at, PayloadShape: map[bool]string{true: "grouped", false: "singleton"}[len(payload) == 4], ScalarEcho: rid03S(payload, "relation"), Tuples: ts, FullRowSHA256: rid03EvidenceHash(r)})
	}
	memberSeen := map[rid03Member]bool{}
	ledgerSeen := map[rid03Ledger]bool{}
	factsSeen := map[rid03Tuple]bool{}
	generated := append([]rid09PrimaryRow{}, a.Raw["access_binding_target_members"]...)
	for _, r := range fresh["access_binding_target_members"] {
		m := rid11BindingMember(r)
		if !p.Policy.allows("access_binding_target_members", r) || memberSeen[m] {
			return proof, false
		}
		memberSeen[m] = true
		created, ok := rid03Cell[time.Time](r, "created_at")
		updated, ok2 := rid03Cell[time.Time](r, "updated_at")
		if !ok || !ok2 || !created.Equal(updated) {
			return proof, false
		}
		var clock json.RawMessage
		for _, producer := range fresh["fga_outbox"] {
			_, tuples, valid := p.Policy.producer(producer)
			at, _ := rid03Cell[time.Time](producer, "created_at")
			if !valid || !at.Equal(created) {
				continue
			}
			for _, tuple := range tuples {
				if p.Policy.Ledger[rid03Ledger{m.Binding, "member", m.Type, m.ID, tuple}] {
					clock = producer["created_at"]
				}
			}
		}
		if len(clock) == 0 {
			return proof, false
		}
		row := rid11RestoreRow(map[string]any{"binding_id": m.Binding, "role_id": m.Role, "rule_fp": m.Rule, "object_type": m.Type, "object_id": m.ID, "verification_status": "ACTIVE", "live": true})
		row["created_at"] = append(json.RawMessage(nil), clock...)
		row["updated_at"] = append(json.RawMessage(nil), clock...)
		if !rid11RestoreRowsEqual([]rid09PrimaryRow{row}, []rid09PrimaryRow{r}) {
			return proof, false
		}
		generated = append(generated, row)
		proof.Members = append(proof.Members, m)
	}
	for _, r := range fresh["access_binding_emitted_tuples"] {
		if !p.Policy.allows("access_binding_emitted_tuples", r) {
			return proof, false
		}
		obj := strings.SplitN(rid03S(r, "object"), ":", 2)
		l := rid03Ledger{rid03S(r, "binding_id"), rid03S(r, "source"), rid03S(r, "member_object_type"), rid03S(r, "member_object_id"), rid03Tuple{rid03S(r, "fga_user"), rid03S(r, "relation"), obj[0], obj[1]}}
		if ledgerSeen[l] {
			return proof, false
		}
		ledgerSeen[l] = true
	}
	for _, r := range fresh["relation_fact"] {
		if !p.Policy.allows("relation_fact", r) {
			return proof, false
		}
		tuple := rid03Tuple{rid03S(r, "subject"), rid03S(r, "relation"), rid03S(r, "object_type"), rid03S(r, "object_id")}
		if factsSeen[tuple] {
			return proof, false
		}
		factsSeen[tuple] = true
		version, _ := rid03Cell[time.Time](r, "source_version")
		at, _ := rid03Cell[time.Time](r, "created_at")
		proof.Facts = append(proof.Facts, rid03FactEvidence{Tuple: rid03EvidenceTupleOf(tuple), SourceVersion: version, CreatedAt: at, MatchingProducerClocks: p.Policy.FactCreated[tuple], ExpectedMaxSourceVersion: p.Policy.FactVersions[tuple], ConditionName: "", ConditionParameters: map[string]string{}, FullRowSHA256: rid03EvidenceHash(r)})
	}
	if !reflect.DeepEqual(memberSeen, p.Policy.Members) || !reflect.DeepEqual(ledgerSeen, p.Policy.Ledger) {
		return proof, false
	}
	expectedFacts := map[rid03Tuple]bool{}
	for tuple := range p.Policy.DirectTuples {
		expectedFacts[tuple] = true
	}
	for _, r := range a.Raw["relation_fact"] {
		delete(expectedFacts, rid03Tuple{rid03S(r, "subject"), rid03S(r, "relation"), rid03S(r, "object_type"), rid03S(r, "object_id")})
	}
	if !reflect.DeepEqual(factsSeen, expectedFacts) {
		return proof, false
	}
	for table := range rid11BindingSchemas {
		proof.Raw[table] = append([]rid09PrimaryRow{}, b.Raw[table]...)
	}
	proof.Raw["access_binding_target_members"] = rid11BindingSortMembers(generated)
	if !rid11RestoreRowsEqual(proof.Raw["access_binding_target_members"], b.Raw["access_binding_target_members"]) {
		return proof, false
	}
	desiredHashes := []string{}
	for coordinate, tuples := range p.Desired {
		set := map[rid03Tuple]bool{}
		for _, tuple := range tuples {
			set[tuple] = true
		}
		desiredHashes = append(desiredHashes, rid03EvidenceHash([]any{coordinate, rid03OrderedEvidenceTuples(set)}))
	}
	sort.Strings(desiredHashes)
	proof.DesiredMemberCount = len(p.Desired)
	proof.DesiredMemberSHA256 = rid03EvidenceHash(desiredHashes)
	proof.NewRowCounts = map[string]int{}
	for table, rows := range fresh {
		proof.NewRowCounts[table] = len(rows)
	}
	proof.ExpectedMaterialization = rid03EvidenceHash(proof.Raw["access_binding_target_members"])
	proof.Tuples = rid03OrderedEvidenceTuples(p.Policy.Tuples)
	return proof, true
}
