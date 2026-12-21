// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func ridUnitOperationEvidence(t *testing.T, a, b rid03NewmanSnapshot, method, account, id string, failed bool) {
	t.Helper()
	const parent = "88250061-e4af-40b5-ad8a-0694269bc401"
	const instance = "103021ea-7aff-4e16-a1de-e87047b1a2c2"
	const extra = "24ff3b4e-4966-4fef-a703-215f0bd46b2a"
	row := func(m map[string]any) rid09PrimaryRow { return rid03UnitRow(t, m) }
	live := func(kind, key, gen string) rid09PrimaryRow {
		return row(map[string]any{"object_type": kind, "object_id": key, "generation": gen})
	}
	before := []rid09PrimaryRow{live("iam.account", account, parent), live("iam.serviceAccount", "peer", extra)}
	after := append([]rid09PrimaryRow{}, before...)
	target, targetID, gen := "iam.account", account, parent
	actor, person := "user", "O"
	switch method {
	case "DeleteServiceAccount":
		target, targetID, gen = "iam.serviceAccount", id, instance
		before = append(before, live(target, id, gen))
		if failed {
			after = append(after, live(target, id, gen))
		}
	case "CreateAccessBinding":
		actor, person = "service_account", "I"
		target, targetID, gen = "iam.accessBinding", id, instance
		after = append(after, live(target, id, gen))
	case "CreateGrantDelegation":
		actor, person = "service_account", "C"
	case "RevokeGrantDelegation":
	default:
		t.Fatal("unknown operation")
	}
	a.Raw["operation_live_instances"] = before
	b.Raw["operation_live_instances"] = after
	at := a.Whole.PrimaryFinishedAt.Add(time.Millisecond)
	metadata := "type.googleapis.com/kaname.cloud.iam.v1." + method + "Metadata"
	a.Raw["operations"] = []rid09PrimaryRow{}
	b.Raw["operations"] = []rid09PrimaryRow{row(map[string]any{"id": "iop-test", "principal_type": actor, "principal_id": person, "metadata_type": metadata, "account_id": account, "resource_id": id, "created_at": at, "done": true})}
	a.Raw["operation_admissions"] = []rid09PrimaryRow{row(map[string]any{"operation_id": "old"})}
	b.Raw["operation_admissions"] = []rid09PrimaryRow{row(map[string]any{"operation_id": "old"}), row(map[string]any{
		"operation_id": "iop-test", "issued_at": at, "principal_type": actor, "principal_id": person, "metadata_type": metadata,
		"target_type": target, "target_id": targetID, "target_generation": gen, "account_id": account, "account_generation": parent,
		"project_id": nil, "project_generation": nil, "proposed": method == "CreateAccessBinding", "mirror": false, "write_proof": nil, "deletion_hold": nil,
	})}
}

func TestRID05DeleteOperationEvidence(t *testing.T) {
	for _, failed := range []bool{false, true} {
		a, b := rid05UnitDeleteSnapshots(t)
		if failed {
			b = a
			b.Raw = map[string][]rid09PrimaryRow{}
			for k, v := range a.Raw {
				b.Raw[k] = append([]rid09PrimaryRow{}, v...)
			}
		}
		ridUnitOperationEvidence(t, a, b, "DeleteServiceAccount", "SYS", "C", failed)
		_, ok := rid05DeleteRawDelta(a, b, "C", "SYS", failed)
		require.True(t, ok, "strict delete must account for the admitted operation and only the deleted instance")
	}
}

// Derive an independent in-memory PRIMARY fixture for installer attempts.
func rid06UnitAdmissions(a, b *rid03NewmanSnapshot, ops []rid09PrimaryRow) {
	for _, s := range []*rid03NewmanSnapshot{a, b} {
		s.Raw[ridAdmissions] = []rid09PrimaryRow{}
		s.Whole.Delivery[ridAdmissions] = ridWholeTable{Columns: strings.Fields(ridAdmissionFields), Rows: []string{}}
		s.Raw[ridInstances] = []rid09PrimaryRow{}
	}
	entry := b.Whole.Delivery[ridAdmissions]
	for i, op := range ops {
		gen := fmt.Sprintf("88250061-e4af-40b5-ad8a-%012x", i+1)
		live := rid09PrimaryRow{"object_type": rid06FailedUnitCell("iam.account"), "object_id": op["account_id"], "generation": rid06FailedUnitCell(gen)}
		a.Raw[ridInstances] = append(a.Raw[ridInstances], live)
		b.Raw[ridInstances] = append(b.Raw[ridInstances], live)
		row := rid09PrimaryRow{
			"operation_id": op["id"], "issued_at": op["created_at"], "principal_type": op["principal_type"], "principal_id": op["principal_id"], "metadata_type": op["metadata_type"],
			"target_type": live["object_type"], "target_id": op["account_id"], "target_generation": live["generation"], "account_id": op["account_id"], "account_generation": live["generation"],
			"project_id": rid06FailedUnitCell(nil), "project_generation": rid06FailedUnitCell(nil), "mirror": rid06FailedUnitCell(false), "proposed": rid06FailedUnitCell(false),
			"write_proof": rid06FailedUnitCell(nil), "deletion_hold": rid06FailedUnitCell(nil),
		}
		raw, _ := json.Marshal(row)
		b.Raw[ridAdmissions] = append(b.Raw[ridAdmissions], row)
		b.Whole.admissionSQLRows = append(b.Whole.admissionSQLRows, raw)
		entry.Rows = append(entry.Rows, rid06ByteSHA(raw))
	}
	sort.Strings(entry.Rows)
	b.Whole.Delivery[ridAdmissions] = entry
}
func TestRIDOperationEvidenceIsExact(t *testing.T) {
	for _, method := range []string{"DeleteServiceAccount", "CreateAccessBinding", "CreateGrantDelegation", "RevokeGrantDelegation"} {
		t.Run(method, func(t *testing.T) {
			makePair := func() (rid03NewmanSnapshot, rid03NewmanSnapshot) {
				a := rid03NewmanSnapshot{Raw: map[string][]rid09PrimaryRow{}}
				b := rid03NewmanSnapshot{Raw: map[string][]rid09PrimaryRow{}}
				a.Whole.PrimaryFinishedAt = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
				ridUnitOperationEvidence(t, a, b, method, "A", "ID", false)
				return a, b
			}
			a, b := makePair()
			valid := func() bool { return ridOperationEvidenceDelta(a, b, method, "A", "ID", false) }
			require.True(t, valid())
			for key := range b.Raw[ridAdmissions][1] {
				a, b = makePair()
				b.Raw[ridAdmissions][1][key] = rid06FailedUnitCell("changed")
				require.False(t, valid(), key)
			}
			for _, table := range []string{ridAdmissions, ridInstances} {
				a, b = makePair()
				delete(b.Raw, table)
				require.False(t, valid())
				a, b = makePair()
				b.Raw[table] = append(b.Raw[table], b.Raw[table][0])
				require.False(t, valid())
			}
			a, b = makePair()
			b.Raw[ridAdmissions][0]["unexpected"] = rid06FailedUnitCell(true)
			require.False(t, valid())
			a, b = makePair()
			b.Raw[ridAdmissions][1]["unexpected"] = rid06FailedUnitCell(true)
			require.False(t, valid())
			a, b = makePair()
			b.Raw[ridInstances][1] = rid11RestoreClone(b.Raw[ridInstances][1])
			b.Raw[ridInstances][1]["generation"] = rid06FailedUnitCell("88250061-e4af-40b5-ad8a-0694269bc499")
			require.False(t, valid())
			a, b = makePair()
			b.Raw[ridInstances] = a.Raw[ridInstances]
			require.Equal(t, method == "CreateGrantDelegation" || method == "RevokeGrantDelegation", valid())
		})
	}
}

func TestRID06InstallerAdmissionsRequireExactPrimaryEvidence(t *testing.T) {
	for _, change := range []string{"legal", "missing", "extra", "actor", "whole", "old-generation", "old-raw", "misbound"} {
		t.Run(change, func(t *testing.T) {
			e, logs, a, b := rid06FailedUnitFixture("S2")
			switch change {
			case "missing":
				delete(b.Raw, ridAdmissions)
			case "extra":
				b.Raw[ridAdmissions] = append(b.Raw[ridAdmissions], b.Raw[ridAdmissions][0])
			case "actor":
				b.Raw[ridAdmissions][0]["principal_id"] = rid06FailedUnitCell("other")
			case "whole":
				b.Whole.Delivery[ridAdmissions].Rows[0] = "unrelated"
			case "old-generation":
				a.Raw[ridInstances][0]["generation"] = rid06FailedUnitCell("88250061-e4af-40b5-ad8a-0694269bc499")
			case "old-raw":
				delete(a.Raw, ridAdmissions)
			case "misbound":
				r := b.Raw[ridAdmissions][0]
				r["account_generation"] = b.Raw[ridAdmissions][1]["account_generation"]
				raw, err := json.Marshal(r)
				require.NoError(t, err)
				b.Whole.admissionSQLRows[0] = raw
				hashes := b.Whole.Delivery[ridAdmissions].Rows
				for i, bytes := range b.Whole.admissionSQLRows {
					hashes[i] = rid06ByteSHA(bytes)
				}
				sort.Strings(hashes)
			}
			_, ok := rid06BuildFailedStartup(e.CaseID, e.RunID, e.TestExecutableSHA256, e, logs, a, b)
			require.Equal(t, change == "legal", ok)
		})
	}
}

func TestRID11RestoreRetainsOperationEvidence(t *testing.T) {
	for _, table := range []string{ridInstances, ridAdmissions} {
		a, b, p := rid11RestoreFixture(t)
		r := rid11RestoreRow(map[string]any{"key": "unchanged"})
		a.Raw[table] = []rid09PrimaryRow{r}
		p.Raw[table] = []rid09PrimaryRow{rid11RestoreClone(r)}
		b.Raw[table] = []rid09PrimaryRow{rid11RestoreClone(r)}
		require.True(t, rid11RestoreUnitAccepted(t, a, b, p))
		b.Raw[table][0]["key"] = rid06FailedUnitCell("changed")
		require.False(t, rid11RestoreUnitAccepted(t, a, b, p))
		b.Raw[table] = []rid09PrimaryRow{r, r}
		require.False(t, rid11RestoreUnitAccepted(t, a, b, p))
		delete(b.Raw, table)
		require.False(t, rid11RestoreUnitAccepted(t, a, b, p))
	}
}
