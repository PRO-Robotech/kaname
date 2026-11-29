// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

func rid11RestoreRoles(t *testing.T, raw map[string][]rid09PrimaryRow, facts *catalog.Facts, before []map[string]any) []map[string]any {
	t.Helper()
	beforeByID := rid03ProjectionRows(t, before)
	out := []map[string]any{}
	withdrawn := map[domain.RoleID][]domain.WithdrawnGrant{}
	orphanRows := raw["role_grant_orphan"]
	sort.Slice(orphanRows, func(i, j int) bool {
		for _, key := range []string{"role_id", "object_type", "verb", "source", "cause"} {
			a, b := rid09PrimaryValue[string](t, orphanRows[i], key), rid09PrimaryValue[string](t, orphanRows[j], key)
			if a != b {
				return a < b
			}
		}
		return false
	})
	for _, r := range orphanRows {
		g := domain.WithdrawnGrant{ObjectType: rid09PrimaryValue[string](t, r, "object_type"), Verb: rid09PrimaryValue[string](t, r, "verb"), Reason: rid09PrimaryValue[string](t, r, "reason"), WithdrawnAt: rid09PrimaryValue[time.Time](t, r, "orphaned_at").Truncate(time.Second), AppliedBy: rid09PrimaryValue[string](t, r, "applied_by")}
		switch rid09PrimaryValue[string](t, r, "source") {
		case "role_verb":
			g.Source = domain.WithdrawnGrantSourceGrant
		case "rule_ref":
			g.Source = domain.WithdrawnGrantSourceRuleRef
		default:
			t.Fatal("unknown primary withdrawal source")
		}
		switch rid09PrimaryValue[string](t, r, "cause") {
		case "catalog_retired":
			g.Cause = domain.WithdrawnGrantCauseCatalogRetired
		case "role_retired":
			g.Cause = domain.WithdrawnGrantCauseRoleRetired
		default:
			t.Fatal("unknown primary withdrawal cause")
		}
		id := rid09PrimaryValue[domain.RoleID](t, r, "role_id")
		withdrawn[id] = append(withdrawn[id], g)
	}
	pruned := map[domain.RoleID][]domain.PrunedSelectorType{}
	// Хранилище может различаться дайджестом правила, тогда как публичная семантика использует DISTINCT по
	// следующим шести полям (ровно та же проекция, что в документированном контракте чтения).
	seenPrune := map[string]bool{}
	pruneRows := append([]rid09PrimaryRow(nil), raw["role_selector_prune"]...)
	sort.SliceStable(pruneRows, func(i, j int) bool {
		for _, k := range []string{"role_id", "object_type", "outcome"} {
			a, b := rid03S(pruneRows[i], k), rid03S(pruneRows[j], k)
			if a != b {
				return a < b
			}
		}
		return false
	})
	for _, row := range pruneRows {
		id := rid09PrimaryValue[string](t, row, "role_id")
		outcome := rid09PrimaryValue[string](t, row, "outcome")
		p := domain.PrunedSelectorType{ObjectType: rid09PrimaryValue[string](t, row, "object_type"), Reason: rid09PrimaryValue[string](t, row, "retired_reason"), PrunedAt: rid09PrimaryValue[time.Time](t, row, "pruned_at").Truncate(time.Second), AppliedBy: rid09PrimaryValue[string](t, row, "applied_by")}
		key := rid03EvidenceHash([]any{id, outcome, p.ObjectType, p.Reason, row["pruned_at"], p.AppliedBy})
		if seenPrune[key] {
			continue
		}
		seenPrune[key] = true
		switch outcome {
		case "shortened":
			p.Outcome = domain.SelectorPruneOutcomeShortened
		case "dropped":
			p.Outcome = domain.SelectorPruneOutcomeDropped
		default:
			t.Fatal("unknown retained primary prune outcome")
		}
		pruned[domain.RoleID(id)] = append(pruned[domain.RoleID(id)], p)
	}
	for _, r := range raw["roles"] {
		d := rid09PrimaryRole(t, r)
		// The restoration rewrites dependent projections. The role tuple and its
		// concurrency token remain the ones retained in the BEFORE snapshot.
		var ok bool
		d.ResourceVersion, ok = beforeByID[string(d.ID)]["resourceVersion"].(string)
		require.True(t, ok && d.ResourceVersion != "", "missing primary BEFORE role version")
		// CreatedByUserID намеренно не является столбцом roles, читаемым roleCols. Его
		// нулевое значение соответствует настоящему чтению из хранилища в домен, а не выдуманному участнику.
		declared := domain.SegmentsOf(d.ID, d.Rules)
		unresolved := []domain.RoleSegment{}
		for _, seg := range declared {
			if _, container := facts.ContainerVerb(seg.ObjectType, seg.Verb); container {
				continue
			}
			present := false
			for _, v := range raw["role_verb"] {
				if rid03S(v, "role_id") == string(d.ID) && rid03S(v, "object_type") == seg.ObjectType && (seg.Verb == "" || rid03S(v, "verb") == seg.Verb) {
					present = true
				}
			}
			if !present {
				unresolved = append(unresolved, seg)
			}
		}
		d.Integrity = domain.HealthOf(len(declared), len(unresolved))
		d.Withdrawn = withdrawn[d.ID]
		d.PrunedSelectorTypes = pruned[d.ID]
		d.TypeVerbs = facts.RolePreviewLookup()
		d.RuleStates = domain.RuleStatesOf(d.Rules, unresolved, d.Withdrawn)
		d.Lifecycle = domain.RoleLifecycle{State: domain.RoleLifecycleDeclared}
		if !rid09PrimaryValue[bool](t, r, "live") {
			d.Lifecycle.State = domain.RoleLifecycleWithdrawn
		}
		if at := rid09PrimaryValue[*time.Time](t, r, "retired_at"); at != nil {
			d.Lifecycle.RetiredAt = at.Truncate(time.Second)
		}
		d.Lifecycle.RetiredReason = rid09PrimaryValue[string](t, r, "retired_reason")
		d.Lifecycle.RetiredBy = rid09PrimaryValue[string](t, r, "retired_by")
		var pb *iamv1.Role
		require.NoError(t, dto.Transfer(dto.FromTo(d, &pb)))
		out = append(out, rid09PrimaryJSON(t, pb))
	}
	return out
}

// Этот оракул применяется ТОЛЬКО между неудачной переписью -> штатным StartBase. Каждое
// публичное READ по-прежнему использует неизменный строгий компаратор. Он не читает AFTER
// для выбора допустимых ролей, привилегий, координат селектора или публичных полей.
// Источники: seed/role_verb_reseed.go; seed/role_rule_ref_reseed.go;
// seed/migrate_backfill.go BackfillOwnerBindings/syncAllSystemRoleSelectorsTx.
type rid11RestorePlan struct {
	Raw               map[string][]rid09PrimaryRow
	Eligible          map[string]bool
	Selectors         map[string]rid09PrimaryRow
	ExistingSelectors map[string]rid09PrimaryRow
	Facts             *catalog.Facts
	Epochs            *rid11RestoreEpochPlan
}

var rid11RestoreSchemas = map[string][]string{
	"role_verb":                   {"role_id", "object_type", "verb", "live"},
	"role_rule_ref":               {"role_id", "module", "resource", "verb", "live"},
	"role_selector_verbs_pending": {"role_id", "enqueued_at"},
	"role_rule_selectors":         {"role_id", "rule_fp", "object_types", "match_labels", "created_at", "updated_at", "arm", "resource_names", "live", "container_type", "container_object_type", "container_arm", "container_resource_names", "container_match_labels", "verbs_by_type", "created_by_subject", "match_access_labels", "container_match_access_labels"},
}

func rid11RestoreError() error {
	return errors.New("FIXTURE_NOT_ACCEPTED: census restoration primary shape or producer contract")
}
func rid11RestoreRow(v map[string]any) rid09PrimaryRow {
	r := rid09PrimaryRow{}
	for k, x := range v {
		r[k], _ = json.Marshal(x)
	}
	return r
}
func rid11RestoreClone(r rid09PrimaryRow) rid09PrimaryRow {
	n := rid09PrimaryRow{}
	for k, v := range r {
		n[k] = append(json.RawMessage(nil), v...)
	}
	return n
}
func rid11RestoreKeys(r rid09PrimaryRow, keys []string) bool {
	if len(r) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := r[k]; !ok {
			return false
		}
	}
	return true
}
func rid11RestoreRowsEqual(a, b []rid09PrimaryRow) bool {
	encode := func(rows []rid09PrimaryRow) []string {
		out := []string{}
		for _, r := range rows {
			var normalized any
			v, _ := json.Marshal(r)
			if json.Unmarshal(v, &normalized) != nil {
				return nil
			}
			v, _ = json.Marshal(normalized)
			out = append(out, string(v))
		}
		sort.Strings(out)
		return out
	}
	return reflect.DeepEqual(encode(a), encode(b))
}
func rid11RestoreGet[T any](r rid09PrimaryRow, k string) (T, error) {
	var v T
	raw, ok := r[k]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return v, rid11RestoreError()
	}
	if json.Unmarshal(raw, &v) != nil {
		return v, rid11RestoreError()
	}
	return v, nil
}
func rid11RestoreArm(a domain.Arm) string {
	switch a {
	case domain.ArmNames:
		return "names"
	case domain.ArmLabels:
		return "labels"
	case domain.ArmAccessLabels:
		return "access_labels"
	default:
		return "anchor"
	}
}
func rid11RestoreStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
func rid11RestoreLabels(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// Факты восстанавливаются из сохранённых физических строк BEFORE, а не сохранённого
// указателя или публичного каталога. Необработанные строки каталога остаются строгими в компараторе.
func rid11RestoreFacts(t *testing.T, raw map[string][]rid09PrimaryRow) *catalog.Facts {
	t.Helper()
	halves := catalog.Halves{}
	for _, r := range raw["catalog_module"] {
		h := &halves.Live
		if !rid09PrimaryValue[bool](t, r, "live") {
			h = &halves.Retired
		}
		h.Modules = append(h.Modules, rid09PrimaryValue[string](t, r, "module"))
	}
	for _, r := range raw["catalog_resource"] {
		d := catalog.ResourceRow{Module: rid09PrimaryValue[string](t, r, "module"), Resource: rid09PrimaryValue[string](t, r, "resource"), ObjectType: rid09PrimaryValue[string](t, r, "object_type")}
		h := &halves.Live
		if rid09PrimaryValue[bool](t, r, "live") {
			d.ParentTypes = rid09PrimaryValue[[]string](t, r, "parent_types")
			d.ParentNames = rid09PrimaryValue[[]string](t, r, "parent_names")
			d.Writes = rid09PrimaryValue[[]string](t, r, "writes")
			d.PublicReadToChildren = rid09PrimaryValue[bool](t, r, "public_read_to_children")
			d.PermanentProject = rid09PrimaryValue[bool](t, r, "permanent_project")
		} else {
			h = &halves.Retired
			d.SupersededBy = rid09PrimaryValue[string](t, r, "superseded_by")
		}
		h.Resources = append(h.Resources, d)
	}
	for _, r := range raw["catalog_verb"] {
		d := catalog.VerbRow{Module: rid09PrimaryValue[string](t, r, "module"), Resource: rid09PrimaryValue[string](t, r, "resource"), Verb: rid09PrimaryValue[string](t, r, "verb"), PerObject: rid09PrimaryValue[bool](t, r, "per_object"), ContainerParent: rid09PrimaryValue[string](t, r, "container_parent"), ContainerRelation: rid09PrimaryValue[string](t, r, "container_relation")}
		h := &halves.Live
		if !rid09PrimaryValue[bool](t, r, "live") {
			h = &halves.Retired
		}
		h.Verbs = append(h.Verbs, d)
	}
	facts, err := catalog.NewFacts(halves)
	require.True(t, err == nil, "retained catalog must form valid immutable facts")
	return facts
}
func rid11BuildRestorePlan(raw map[string][]rid09PrimaryRow, facts *catalog.Facts) (rid11RestorePlan, error) {
	p := rid11RestorePlan{Raw: map[string][]rid09PrimaryRow{}, Eligible: map[string]bool{}, Selectors: map[string]rid09PrimaryRow{}, ExistingSelectors: map[string]rid09PrimaryRow{}, Facts: facts}
	if facts == nil {
		return p, rid11RestoreError()
	}
	for table, rows := range raw {
		p.Raw[table] = []rid09PrimaryRow{}
		for _, r := range rows {
			p.Raw[table] = append(p.Raw[table], rid11RestoreClone(r))
		}
	}
	for table, keys := range rid11RestoreSchemas {
		rows, ok := raw[table]
		if !ok {
			return p, rid11RestoreError()
		}
		for _, r := range rows {
			if !rid11RestoreKeys(r, keys) {
				return p, rid11RestoreError()
			}
		}
	}
	seenRoles := map[string]bool{}
	for _, r := range raw["roles"] {
		id, e := rid11RestoreGet[string](r, "id")
		if e != nil || id == "" || seenRoles[id] {
			return p, rid11RestoreError()
		}
		seenRoles[id] = true
		live, e := rid11RestoreGet[bool](r, "live")
		if e != nil {
			return p, e
		}
		system, e := rid11RestoreGet[bool](r, "is_system")
		if e != nil {
			return p, e
		}
		rules, err := domain.DecodeRules(r["rules"])
		if err != nil {
			return p, rid11RestoreError()
		}
		if !live || !system || len(rules) == 0 {
			continue
		}
		owner, e := rid11RestoreGet[string](r, "owner_module")
		if e != nil {
			if string(r["owner_module"]) != "null" {
				return p, e
			}
			owner = ""
		}
		p.Eligible[id] = true
		policy := domain.PolicyOfRole(system, owner)
		sels := facts.GrantSelectors(rules.MaterializingSelectors(), policy)
		for _, v := range facts.RoleVerbsFromSelectors(sels, policy) {
			p.Raw["role_verb"] = append(p.Raw["role_verb"], rid11RestoreRow(map[string]any{"role_id": id, "object_type": v.ObjectType, "verb": v.Verb, "live": true}))
		}
		for _, ref := range domain.RuleRefsOf(rules) {
			var verb any
			if !ref.IsAnchor() {
				verb = ref.Verb
			}
			p.Raw["role_rule_ref"] = append(p.Raw["role_rule_ref"], rid11RestoreRow(map[string]any{"role_id": id, "module": ref.Module, "resource": ref.Resource, "verb": verb, "live": true}))
		}
		// BackfillOwnerBindings сначала заново проецирует полные селекторы из нефильтрованных
		// MaterializingSelectors. Следующий повторный посев заполняет точные выдачи каждого правила.
		for _, sel := range sels {
			if len(sel.ObjectTypes) == 0 {
				continue
			}
			key := id + "\x00" + sel.RuleFP
			if _, ok := p.Selectors[key]; ok {
				return p, rid11RestoreError()
			}
			var containerType, containerObjectType, containerArm any
			containerNames := []string{}
			var containerLabels, containerAccessLabels map[string]string
			if c := sel.Container; c != nil {
				containerType = c.Type
				model, ok := facts.FGAObjectType(c.Type)
				if !ok {
					return p, rid11RestoreError()
				}
				containerObjectType = model
				containerArm = rid11RestoreArm(c.Arm)
				containerNames = rid11RestoreStrings(c.ResourceNames)
				containerLabels, containerAccessLabels = c.MatchLabels, c.MatchAccessLabels
			}
			// Только object_types, действительно сохранённые синхронизацией, могут перегруппировываться;
			// привилегия или посторонний ключ каталога не импортируются из другого правила.
			grants := map[string][]string{}
			for _, typ := range sel.ObjectTypes {
				if v, ok := sel.Grants[typ]; ok {
					grants[typ] = v
				}
			}
			p.Selectors[key] = rid11RestoreRow(map[string]any{
				"role_id":                       id,
				"rule_fp":                       sel.RuleFP,
				"object_types":                  sel.ObjectTypes,
				"match_labels":                  rid11RestoreLabels(sel.MatchLabels),
				"match_access_labels":           rid11RestoreLabels(sel.MatchAccessLabels),
				"arm":                           rid11RestoreArm(sel.Arm),
				"resource_names":                rid11RestoreStrings(sel.ResourceNames),
				"live":                          true,
				"container_type":                containerType,
				"container_object_type":         containerObjectType,
				"container_arm":                 containerArm,
				"container_resource_names":      containerNames,
				"container_match_labels":        rid11RestoreLabels(containerLabels),
				"container_match_access_labels": rid11RestoreLabels(containerAccessLabels),
				"verbs_by_type":                 grants,
				"created_by_subject":            sel.CreatedBySubject,
			})
		}
	}
	// Заменяем допустимые проекции, не объединяем. Полные посторонние строки сохраняем.
	for _, table := range []string{"role_verb", "role_rule_ref"} {
		derived := p.Raw[table][len(raw[table]):]
		p.Raw[table] = []rid09PrimaryRow{}
		for _, r := range raw[table] {
			if !p.Eligible[rid03S(r, "role_id")] {
				p.Raw[table] = append(p.Raw[table], rid11RestoreClone(r))
			}
		}
		p.Raw[table] = append(p.Raw[table], derived...)
	}
	p.Raw["role_selector_verbs_pending"] = []rid09PrimaryRow{}
	for _, r := range raw["role_selector_verbs_pending"] {
		if !p.Eligible[rid03S(r, "role_id")] {
			p.Raw["role_selector_verbs_pending"] = append(p.Raw["role_selector_verbs_pending"], rid11RestoreClone(r))
		}
	}
	seen := map[string]bool{}
	for _, r := range raw["role_rule_selectors"] {
		key := rid03S(r, "role_id") + "\x00" + rid03S(r, "rule_fp")
		if seen[key] {
			return p, rid11RestoreError()
		}
		seen[key] = true
		p.ExistingSelectors[key] = r
	}
	return p, nil
}

// ЕДИНСТВЕННЫЙ допуск часов — независимо выявленный UPSERT общей транзакции
// syncAllSystemRoleSelectorsTx. Сама перегруппировка не разрешает править временные метки.
func rid11RestoreSelectorsValid(p rid11RestorePlan, actual []rid09PrimaryRow, lower, upper time.Time) bool {
	if lower.IsZero() || upper.Before(lower) {
		return false
	}
	seen := map[string]bool{}
	var syncClock time.Time
	for _, r := range actual {
		if !rid11RestoreKeys(r, rid11RestoreSchemas["role_rule_selectors"]) {
			return false
		}
		key := rid03S(r, "role_id") + "\x00" + rid03S(r, "rule_fp")
		if seen[key] {
			return false
		}
		seen[key] = true
		if !p.Eligible[rid03S(r, "role_id")] {
			old, ok := p.ExistingSelectors[key]
			if !ok || !rid11RestoreRowsEqual([]rid09PrimaryRow{old}, []rid09PrimaryRow{r}) {
				return false
			}
			continue
		}
		expected, ok := p.Selectors[key]
		if !ok {
			return false
		}
		at, e := rid11RestoreGet[time.Time](r, "updated_at")
		if e != nil || at.Before(lower) || at.After(upper) {
			return false
		}
		if !syncClock.IsZero() && !syncClock.Equal(at) {
			return false
		}
		syncClock = at
		created, e := rid11RestoreGet[time.Time](r, "created_at")
		if e != nil || created.IsZero() || created.After(at) {
			return false
		}
		if old, ok := p.ExistingSelectors[key]; ok {
			oldCreated, e := rid11RestoreGet[time.Time](old, "created_at")
			if e != nil || !created.Equal(oldCreated) {
				return false
			}
			oldUpdated, e := rid11RestoreGet[time.Time](old, "updated_at")
			if e != nil || oldUpdated.IsZero() || oldUpdated.After(lower) || oldCreated.After(oldUpdated) {
				return false
			}
		} else if !created.Equal(at) {
			return false
		}
		for k, v := range expected {
			if !rid11RestoreRowsEqual([]rid09PrimaryRow{{k: v}}, []rid09PrimaryRow{{k: r[k]}}) {
				return false
			}
		}
	}
	for key := range p.Selectors {
		if !seen[key] {
			return false
		}
	}
	for key, r := range p.ExistingSelectors {
		if !p.Eligible[rid03S(r, "role_id")] && !seen[key] {
			return false
		}
	}
	return true
}
func rid11RestoreRawValid(p rid11RestorePlan, a rid03NewmanSnapshot, b rid03NewmanSnapshot, bindingProof ...rid11BindingRestoreProof) bool {
	if len(p.Raw) != len(b.Raw) || !reflect.DeepEqual(a.Whole.Separation, b.Whole.Separation) || len(a.Whole.Delivery) != len(b.Whole.Delivery) {
		return false
	}
	if p.Epochs != nil && !rid11RestoreEpochsValid(*p.Epochs, a, b) {
		return false
	}
	for table, rows := range p.Raw {
		actual, ok := b.Raw[table]
		if !ok {
			return false
		}
		if p.Epochs != nil && rid11RestoreEpochSchemas[table] != nil {
			continue // Проверено независимо по BEFORE и полным хешам обеих ведомостей.
		}
		if table == "role_rule_selectors" {
			if !rid11RestoreSelectorsValid(p, actual, a.Whole.PrimaryFinishedAt, b.Whole.PrimaryStartedAt) {
				return false
			}
		} else if !rid11RestoreRowsEqual(rows, actual) {
			return false
		}
	}
	for table, old := range a.Whole.Delivery {
		now, ok := b.Whole.Delivery[table]
		if !ok || !reflect.DeepEqual(old.Columns, now.Columns) {
			return false
		}
		keys, allowed := rid11RestoreSchemas[table]
		if !allowed && p.Epochs != nil {
			keys, allowed = rid11RestoreEpochSchemas[table]
		}
		if !allowed && len(bindingProof) == 1 && bindingProof[0].Enabled {
			keys, allowed = rid11BindingSchemas[table]
		}
		if allowed {
			cols := append([]string(nil), old.Columns...)
			want := append([]string(nil), keys...)
			sort.Strings(cols)
			sort.Strings(want)
			if !reflect.DeepEqual(cols, want) {
				return false
			}
		} else if !reflect.DeepEqual(old, now) {
			return false
		}
	}
	return reflect.DeepEqual(a.BusinessAudit, b.BusinessAudit)
}

// Необработанные ячейки операций/аутентификации не выходят наружу. Диагностика безусловна и
// предшествует любому утверждению оракула, в том числе отказам декодирования схемы/DTO.
func rid11RequireCensusRestoration(t *testing.T, w *ridLifecycleWorld, a, b rid03NewmanSnapshot) {
	t.Helper()
	rid08Write(t, w.f.session.Root, "rid11-census-restoration-coordinate-diagnostic", rid11CoordinateDiagnostic(a, b))
	type delta struct {
		BeforeColumns, AfterColumns []string
		BeforeCount, AfterCount     int
		BeforeHash, AfterHash       string
		ColumnHashes                map[string][2]string
	}
	census := map[string]delta{}
	tables := map[string]bool{}
	for k := range a.Raw {
		tables[k] = true
	}
	for k := range b.Raw {
		tables[k] = true
	}
	for table := range tables {
		ar, br := a.Raw[table], b.Raw[table]
		cols := map[string]bool{}
		for _, rows := range [][]rid09PrimaryRow{ar, br} {
			for _, r := range rows {
				for c := range r {
					cols[c] = true
				}
			}
		}
		ch := map[string][2]string{}
		for col := range cols {
			hash := func(rows []rid09PrimaryRow) string {
				cells := []string{}
				for _, r := range rows {
					if v, ok := r[col]; ok {
						cells = append(cells, rid03EvidenceHash(v))
					} else {
						cells = append(cells, "MISSING")
					}
				}
				sort.Strings(cells)
				return rid03EvidenceHash(cells)
			}
			ch[col] = [2]string{hash(ar), hash(br)}
		}
		ac, bc := a.Whole.Delivery[table].Columns, b.Whole.Delivery[table].Columns
		if table == "operations" {
			ac, bc = a.Whole.Bookkeeping[table].Columns, b.Whole.Bookkeeping[table].Columns
		}
		census[table] = delta{ac, bc, len(ar), len(br), rid03EvidenceHash(ar), rid03EvidenceHash(br), ch}
	}
	rid08Write(t, w.f.session.Root, "rid11-census-restoration-all-table-diagnostics", map[string]any{"sourceDerivedOracle": true, "actualNewmanExecuted": false, "wholeDoDAccepted": false, "beforeWhole": a.Whole, "afterWhole": b.Whole, "tables": census, "beforeProjectionSHA256": rid03EvidenceHash(a.Projection), "afterProjectionSHA256": rid03EvidenceHash(b.Projection), "beforeBusinessSHA256": rid03EvidenceHash(a.BusinessAudit), "afterBusinessSHA256": rid03EvidenceHash(b.BusinessAudit)})
	facts := rid11RestoreFacts(t, a.Raw)
	p, err := rid11BuildRestorePlan(a.Raw, facts)
	require.True(t, err == nil, "closed BEFORE restoration premise")
	// Допуск касается только обычной материализации существующей выдачи после
	// сохранённой границы отказа. Первичная контрольная точка неудачного запуска не меняется.
	bindingChanged := false
	for table := range rid11BindingSchemas {
		bindingChanged = bindingChanged || !rid11RestoreRowsEqual(a.Raw[table], b.Raw[table])
	}
	require.True(t, rid11LegacyRestorationEnvironment(w.f.session.Environment), "FIXTURE_NOT_ACCEPTED: restoration epoch contract requires legacy startup")
	bp := rid11BindingRestorePlan{}
	bindingProof := rid11BindingRestoreProof{}
	expected := a.Projection
	if bindingChanged {
		var valid bool
		bp, valid = rid11BuildBindingRestore(a, facts, b.Whole.PrimaryStartedAt)
		if !valid {
			t.Logf("RID11_BINDING_PREMISE reason=%s", bp.PremiseReason)
		}
		require.True(t, valid, "FIXTURE_NOT_ACCEPTED: closed BEFORE binding restoration premise")
		bindingProof, valid = rid11ValidateBindingRestore(a, b, bp)
		require.True(t, valid, "closed primary binding restoration coordinates and producer clocks")
		for table, rows := range bindingProof.Raw {
			p.Raw[table] = rows
		}
		expected, valid = rid11BindingProjection(a, bindingProof.Raw["access_binding_target_members"])
		require.True(t, valid, "complete BEFORE-derived materialization projection")
	}
	epochs, valid := rid11BuildRestoreEpochPlan(a.Raw, p, bp)
	require.True(t, valid, "FIXTURE_NOT_ACCEPTED: closed BEFORE restoration epoch footprint")
	p.Epochs = &epochs
	require.True(t, rid11RestoreRawValid(p, a, b, bindingProof), "exact source-derived restoration raw delta; safe all-column diagnostics retained")
	expected.Roles = rid11RestoreRoles(t, p.Raw, facts, a.Projection.Roles)
	require.True(t, reflect.DeepEqual(expected, b.Projection), "complete independently derived restoration projection")
	if !bindingChanged {
		rid04RequireGDGUnchanged(t, a, b)
	} else {
		// Строки G/GD, их субъекты и вся прежняя история остаются неизменными.
		// Новые members/ledger проверены выше; materializedAt выведен из их clocks.
		for _, table := range []string{"access_bindings", "access_binding_subjects", "grant_delegations"} {
			require.True(t, reflect.DeepEqual(a.Raw[table], b.Raw[table]), "unchanged complete G/GD identities and subjects")
		}
		require.True(t, reflect.DeepEqual(a.Projection.Delegations, b.Projection.Delegations), "unchanged full GD projection")
	}
	ridRequireOwnCeilingsPreserved(t, a.Whole, b.Whole)
	require.True(t, reflect.DeepEqual(a.Whole.Bookkeeping["operations"], b.Whole.Bookkeeping["operations"]), "zero new/unchanged complete operations")
	rid08Write(t, w.f.session.Root, "rid11-census-restoration-accepted", map[string]any{"sourceDerivedOracle": true, "actualNewmanExecuted": false, "wholeDoDAccepted": false, "bindingRestoration": bindingProof, "eligibleRoleCount": len(p.Eligible), "beforeDerivedRoleVerbSHA256": rid03EvidenceHash(p.Raw["role_verb"]), "beforeDerivedRuleRefSHA256": rid03EvidenceHash(p.Raw["role_rule_ref"]), "beforeDerivedSelectorSemanticsSHA256": rid03EvidenceHash(p.Selectors), "selectorClockLower": a.Whole.PrimaryFinishedAt, "selectorClockUpper": b.Whole.PrimaryStartedAt, "actualRawSHA256": rid03EvidenceHash(b.Raw), "expectedProjectionSHA256": rid03EvidenceHash(expected), "actualProjectionSHA256": rid03EvidenceHash(b.Projection)})
}
