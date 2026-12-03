// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

// feed_registry.go — the closed code-registry of CONFIRMED-fed object types
// eligible for ordinary match_labels (ARM_LABELS) selection. This stays in the
// pure domain so Rule.Validate can check the feed without other packages.
//
// A match_labels rule is allowed ONLY on a `<module>.<resource>` here:
//   - mirror-fed: what vpc/compute/loadbalancer emit into resource_mirror;
//   - iam-direct: ALL iam-native resource types (project/account + the content
//     types user/serviceAccount/group/role/accessBinding) — they carry a `labels`
//     column on their own table and an iam-hierarchy containment.
//
// Unified visibility model: EVERY iam-native type is label-selectable on par with
// account/project (owner direction — single model for all iam types). This
// supersedes the earlier split where iam content types were materializable ONLY by
// ARM_ANCHOR/ARM_NAMES; they are now ALSO ARM_LABELS-selectable (their own-table
// labels @> matchLabels is matched same-DB by the reconciler — no self-mirror,
// the graph stays acyclic).
//
// This is the source of truth for ordinary label-selectability. ARM_NAMES
// (resource_names) is NOT feed-gated — any type may be pinned by id.

import "sort"

var labelSelectableTypes = map[string]struct{}{
	// compute — mirror-fed via compute→iam RegisterResource.
	"compute.instance": {},
	// Ключ входа несёт СВОИ метки (mirror-fed тем же путём), поэтому он
	// выбирается по меткам и материализуется. Без записи здесь набор
	// AllMaterializableTypes() его не содержал бы, селекторы системных ролей его
	// не проецировали бы, и создатель получал бы отказ на СВОЁМ свежем ключе.
	"compute.guestAccessKey": {},
	// Группа размещения несёт свои метки тем же путём.
	"compute.placementGroup": {},

	// vpc — mirror-fed via vpc→iam RegisterResource extended payload.
	//
	// `vpc.cidrGroup` (именованный набор префиксов) заведён здесь ВМЕСТЕ с типом
	// модели, а не следом за ним: его Create эмитит тот же указатель
	// принадлежности с собственными labels, что и сосед `vpc.securityGroup`
	// (ProjectHierarchyItem(..., "vpc_cidr_group", ..., labels)), поэтому он
	// label-selectable и материализуем на общих основаниях. Пропуск этой строки
	// — тот же класс, что #71 у storage: тип объявлен в модели, кортеж
	// принадлежности доезжает, а привязка невидима подбору, и создатель получает
	// отказ на СВОЁМ свежем наборе. Класс держит гейт
	// authzmap/verb_type_materializable_test.go, а не эта заметка.
	"vpc.network":          {},
	"vpc.subnet":           {},
	"vpc.securityGroup":    {},
	"vpc.routeTable":       {},
	"vpc.address":          {},
	"vpc.gateway":          {},
	"vpc.networkInterface": {},
	"vpc.cidrGroup":        {},

	// loadbalancer (kacho-nlb) — mirror-fed via nlb→iam RegisterResource.
	"loadbalancer.networkLoadBalancers": {},
	"loadbalancer.targetGroups":         {},
	"loadbalancer.listeners":            {},

	// registry (kacho-registry) — the namespace `registries` carries own-table
	// labels driving authz label-scope (mirror-fed via registry→iam
	// RegisterResource). Zot repositories have no ordinary label feed.
	"registry.registries": {},

	// storage (kacho-storage) — Volume/Snapshot/Image carry own-table labels
	// (mirror-fed via storage→iam RegisterResource `Labels` payload), exactly like
	// vpc/compute, so they are label-selectable AND materializable. #71: without
	// these the wildcard-expansion set AllMaterializableTypes() excluded storage →
	// SyncAllSystemRoleSelectors never projected storage into the edit/view/admin
	// role_rule_selectors → the reconciler materialized NO per-object v_* for a
	// project-editor binding → the owner got 403 on their OWN just-created volume
	// (the storage_volume tuple carried only `#project`, no v_get for the creator).
	"storage.volumes":   {},
	"storage.snapshots": {},
	"storage.images":    {},

	// iam-direct — labels live on the native table + an iam-hierarchy
	// containment. Unified model: ALL iam-native types are label-selectable,
	// matched SAME-DB from their own table (no self-mirror, acyclic).
	"iam.project":        {},
	"iam.account":        {},
	"iam.user":           {},
	"iam.serviceAccount": {},
	"iam.group":          {},
	"iam.role":           {},
	"iam.accessBinding":  {},
}

// IsLabelSelectableType reports whether a `<module>.<resource>` type may carry a
// match_labels (ARM_LABELS) selector. Unified model: every iam-native
// type is label-selectable (project/account + the content types
// user/serviceAccount/group/role/accessBinding). It consults ONLY
// labelSelectableTypes, which excludes registry.repositories.
func IsLabelSelectableType(objectType string) bool {
	_, ok := labelSelectableTypes[objectType]
	return ok
}

// isAccessLabelSelectableType reports which types support matchAccessLabels.
// For a registered repository Kaname owns the access_labels map in resource_mirror,
// populated by the protected resource metadata writer.
func isAccessLabelSelectableType(objectType string) bool {
	return IsLabelSelectableType(objectType) || objectType == "registry.repositories"
}

// materializableTypes — the closed set the reconciler can materialize per-object.
// It is labelSelectableTypes ∪ {registry.repositories}. A repository held in Zot
// provides no ordinary labels, and owner and wildcard grants still expand onto
// it so that its images are reachable by the owner.
var materializableTypes = func() map[string]struct{} {
	m := make(map[string]struct{}, len(labelSelectableTypes)+1)
	for ty := range labelSelectableTypes {
		m[ty] = struct{}{}
	}
	m["registry.repositories"] = struct{}{}
	return m
}()

// AllMaterializableTypes returns the closed, sorted, deduped set of
// `<module>.<resource>` types the reconciler can materialize per-object. It is the
// wildcard-expansion set for a BOUNDED-scope `*.*` rule (issue kacho-iam#224 / D-8a): an owner
// role bound at ACCOUNT/PROJECT becomes an explicit per-object admin on EVERY object
// kind inside the scope, instead of relying on the FGA derivation cascade.
//
// This is a STRICT SUPERSET of labelSelectableTypes, differing by exactly
// registry.repositories (no ordinary label feed). Every other materializable type
// (mirror-fed vpc/compute/loadbalancer + EVERY iam-native type)
// is also ARM_LABELS-selectable. The iam content types (user/serviceAccount/group/
// role/accessBinding) remain materializable by ARM_ANCHOR/ARM_NAMES (replacing the
// flat model's missing `from account` cascade with per-object materialization) AND
// are additionally label-selectable.
//
// Sorted so the resulting selector + role_rule_selectors index are deterministic
// (stable fast-path JOIN + migration-seed lockstep, rule_wildcard_scope_test.go).
func AllMaterializableTypes() []string {
	out := make([]string, 0, len(materializableTypes))
	for ty := range materializableTypes {
		out = append(out, ty)
	}
	sort.Strings(out)
	return out
}
