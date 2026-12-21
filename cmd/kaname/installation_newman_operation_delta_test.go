// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"reflect"
	"regexp"
)

const (
	ridAdmissions      = "operation_admissions"
	ridInstances       = "operation_live_instances"
	ridAdmissionFields = "operation_id issued_at principal_type principal_id metadata_type target_type target_id target_generation account_id account_generation project_id project_generation proposed mirror write_proof deletion_hold"
)

type ridInstance struct{ kind, id string }

var ridGeneration = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

func ridInstanceMap(rows []rid09PrimaryRow) (map[ridInstance]string, bool) {
	out := make(map[ridInstance]string, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		key := ridInstance{rid03S(r, "object_type"), rid03S(r, "object_id")}
		gen := rid03S(r, "generation")
		if !rid03Columns(r, "object_type object_id generation") || key.kind == "" || key.id == "" || out[key] != "" || seen[gen] || !ridGeneration.MatchString(gen) {
			return nil, false
		}
		out[key] = gen
		seen[gen] = true
	}
	return out, true
}

// These public actions already verify the typed command, principal and
// outcome against PRIMARY. Independently bind each admission to that exact
// operation and to the generations observed on the corresponding side.
func ridAdmissionMatches(row, op rid09PrimaryRow, target ridInstance, generation, account, parent string, proposed bool) bool {
	if !rid03Columns(row, ridAdmissionFields) || generation == "" || account == "" || parent == "" || rid03S(op, "id") == "" || rid03S(op, "principal_id") == "" || rid03S(op, "created_at") == "" || rid03S(op, "account_id") != account {
		return false
	}
	for _, pair := range [][2]string{{"operation_id", "id"}, {"issued_at", "created_at"}, {"principal_id", "principal_id"}, {"principal_type", "principal_type"}, {"metadata_type", "metadata_type"}} {
		if !reflect.DeepEqual(row[pair[0]], op[pair[1]]) {
			return false
		}
	}
	return rid03S(row, "target_type") == target.kind && rid03S(row, "target_id") == target.id &&
		rid03S(row, "target_generation") == generation && rid03S(row, "account_id") == account &&
		rid03S(row, "account_generation") == parent && rid03SameCell(row, "project_id", nil) &&
		rid03SameCell(row, "project_generation", nil) && rid03SameCell(row, "mirror", false) &&
		rid03SameCell(row, "proposed", proposed) && rid03SameCell(row, "write_proof", nil) && rid03SameCell(row, "deletion_hold", nil)
}

func ridOperationEvidenceDelta(a, b rid03NewmanSnapshot, method, account, id string, failed bool) bool {
	for _, table := range []string{"operations", ridAdmissions, ridInstances} {
		if _, ok := a.Raw[table]; !ok {
			return false
		}
		if _, ok := b.Raw[table]; !ok {
			return false
		}
	}
	ops, ok := rid03NewEvidenceRows(a.Raw["operations"], b.Raw["operations"])
	if !ok || len(ops) != 1 {
		return false
	}
	admissions, ok := rid03NewEvidenceRows(a.Raw[ridAdmissions], b.Raw[ridAdmissions])
	if !ok || len(admissions) != 1 {
		return false
	}
	old, ok := ridInstanceMap(a.Raw[ridInstances])
	if !ok {
		return false
	}
	now, ok := ridInstanceMap(b.Raw[ridInstances])
	if !ok {
		return false
	}
	op := ops[0]
	if id == "" || rid03S(op, "resource_id") != id || rid03S(op, "metadata_type") != "type.googleapis.com/kaname.cloud.iam.v1."+method+"Metadata" || !rid03SameCell(op, "done", true) {
		return false
	}
	target := ridInstance{"iam.account", account}
	parent := old[target]
	generation := parent
	actor := "user"
	proposed := false
	switch method {
	case "CreateAccessBinding":
		actor = "service_account"
		proposed = true
		target = ridInstance{"iam.accessBinding", id}
		generation = now[target]
		if failed || old[target] != "" || generation == "" {
			return false
		}
		// The added row must not replace any existing key or generation.
		delete(now, target)
	case "DeleteServiceAccount":
		target = ridInstance{"iam.serviceAccount", id}
		generation = old[target]
		if !failed {
			delete(old, target)
		}
	case "CreateGrantDelegation":
		actor = "service_account"
	case "RevokeGrantDelegation":
		// Both delegation commands attach to the account, not to the delegate.
	default:
		return false
	}
	return reflect.DeepEqual(old, now) && rid03S(op, "principal_type") == actor && ridAdmissionMatches(admissions[0], op, target, generation, account, parent, proposed)
}

// A refused sequential installation can still record CreateGrantDelegation
// for the attempted prefix of accounts. The ordinary startup proof checks
// that prefix and the exact typed terminal results. The only other new rows
// must match those operations one-to-one, including their primary SQL hashes.
func rid06InstallerAdmissions(a, b rid03NewmanSnapshot, operations []rid06FailedOperationWitness) bool {
	before, oldHashes, ok := rid06FailedBoundRows(a.Whole, ridAdmissions)
	if !ok {
		return false
	}
	after, newHashes, ok := rid06FailedBoundRows(b.Whole, ridAdmissions)
	if !ok || len(after) != len(before)+len(operations) {
		return false
	}
	for id, h := range oldHashes {
		if newHashes[id] != h {
			return false
		}
	}
	for _, s := range []struct {
		snapshot rid03NewmanSnapshot
		rows     map[string]rid09PrimaryRow
	}{{a, before}, {b, after}} {
		raw, present := s.snapshot.Raw[ridAdmissions]
		if !present || len(raw) != len(s.rows) {
			return false
		}
		seen := map[string]bool{}
		for _, row := range raw {
			id := rid03S(row, "operation_id")
			if seen[id] || !reflect.DeepEqual(row, s.rows[id]) {
				return false
			}
			seen[id] = true
		}
	}
	live, ok := ridInstanceMap(a.Raw[ridInstances])
	if !ok {
		return false
	}
	byID := map[string]rid09PrimaryRow{}
	for _, op := range b.Raw["operations"] {
		byID[rid03S(op, "id")] = op
	}
	for _, item := range operations {
		key := ridInstance{"iam.account", item.AccountID}
		if before[item.ID] != nil || !ridAdmissionMatches(after[item.ID], byID[item.ID], key, live[key], item.AccountID, live[key], false) {
			return false
		}
	}
	return true
}

func rid06DomainLedgerEqual(a, b ridWholeDeliverySnapshot) bool {
	if len(a.Delivery) != len(b.Delivery) {
		return false
	}
	for table, old := range a.Delivery {
		current, present := b.Delivery[table]
		if !present || !reflect.DeepEqual(old.Columns, current.Columns) {
			return false
		}
		if table != ridAdmissions && !reflect.DeepEqual(old, current) {
			return false
		}
	}
	return true
}
