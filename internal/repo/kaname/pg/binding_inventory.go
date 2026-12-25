// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// bindingInventoryStore partitions the complete carrier reads in the current
// RR snapshot. The owner independently verifies the rows before authorizing
// the proposed commands. Every member state and ledger row is retained.
type bindingInventoryStore struct {
	*bindingSnapshotStore
	sequence *bindingSequenceCapture
	members  map[reconcile.MemberCoord][]domain.TargetMember
	ledger   map[reconcile.MemberCoord][]domain.MembershipTuple
}

func newBindingInventoryStore(store *bindingSnapshotStore, sequence *bindingSequenceCapture) (*bindingInventoryStore, error) {
	inventory := &bindingInventoryStore{
		bindingSnapshotStore: store,
		sequence:             sequence,
		members:              make(map[reconcile.MemberCoord][]domain.TargetMember),
		ledger:               make(map[reconcile.MemberCoord][]domain.MembershipTuple),
	}
	if err := inventory.check(sequence.binding); err != nil {
		return nil, err
	}
	source := sequence.parents.source
	key := resourceSourceKey{kind: resourceSourceBindingMembers, typ: "binding", id: string(sequence.binding)}
	memberRows, complete := source.entries[key]
	if !complete {
		return nil, kaname.ErrSourceUnconfirmed
	}
	key.kind = resourceSourceBindingLedger
	ledgerRows, complete := source.entries[key]
	if !complete {
		return nil, kaname.ErrSourceUnconfirmed
	}
	members, err := resourceDecodeRows[struct {
		Binding domain.AccessBindingID    `json:"binding_id"`
		Role    domain.RoleID             `json:"role_id"`
		RuleFP  string                    `json:"rule_fp"`
		Type    string                    `json:"object_type"`
		ID      string                    `json:"object_id"`
		Status  domain.VerificationStatus `json:"verification_status"`
	}](memberRows)
	if err != nil {
		return nil, err
	}
	for _, row := range members {
		if row.Binding != sequence.binding || row.Type == "" || row.ID == "" {
			return nil, kaname.ErrSourceUnconfirmed
		}
		coord := reconcile.MemberCoord{ObjectType: row.Type, ObjectID: row.ID}
		inventory.members[coord] = append(inventory.members[coord], domain.TargetMember{
			BindingID: row.Binding, RoleID: row.Role, RuleFP: row.RuleFP,
			ObjectType: row.Type, ObjectID: row.ID, VerificationStatus: row.Status,
		})
	}
	for _, rows := range inventory.members {
		slices.SortStableFunc(rows, func(a, b domain.TargetMember) int { return strings.Compare(a.RuleFP, b.RuleFP) })
	}
	ledger, err := resourceDecodeRows[struct {
		Binding  domain.AccessBindingID `json:"binding_id"`
		Type     string                 `json:"member_object_type"`
		ID       string                 `json:"member_object_id"`
		User     string                 `json:"fga_user"`
		Relation string                 `json:"relation"`
		Object   string                 `json:"object"`
	}](ledgerRows)
	if err != nil {
		return nil, err
	}
	for _, row := range ledger {
		// Binding-level tuples have an empty member coordinate. Retain them
		// in the source inventory without attributing them to any object.
		if row.Binding != sequence.binding {
			return nil, kaname.ErrSourceUnconfirmed
		}
		coord := reconcile.MemberCoord{ObjectType: row.Type, ObjectID: row.ID}
		inventory.ledger[coord] = append(inventory.ledger[coord], domain.MembershipTuple{User: row.User, Relation: row.Relation, Object: row.Object})
	}
	return inventory, nil
}

func (s *bindingInventoryStore) check(binding domain.AccessBindingID) error {
	if s.sequence == nil || s.sequence.binding != binding || s.sequence.parents == nil || s.bindingSnapshotStore == nil {
		return kaname.ErrSourceUnconfirmed
	}
	parent := s.sequence.parents
	source := parent.source
	if source == nil || source.sealed || source.stageTX != parent.tx || parent.tx != s.tx ||
		source.lifetime == nil || source.lifetime.ended || source.lifetime.prepared != nil {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func (s *bindingInventoryStore) CurrentMembersForObject(ctx context.Context, binding domain.AccessBindingID, typ, id string) ([]domain.TargetMember, error) {
	if err := s.check(binding); err != nil {
		return nil, err
	}
	return slices.Clone(s.members[reconcile.MemberCoord{ObjectType: typ, ObjectID: id}]), ctx.Err()
}

func (s *bindingInventoryStore) LedgerTuplesForMember(ctx context.Context, binding domain.AccessBindingID, coord reconcile.MemberCoord) ([]domain.MembershipTuple, error) {
	if err := s.check(binding); err != nil {
		return nil, err
	}
	return slices.Clone(s.ledger[coord]), ctx.Err()
}

func (s *bindingInventoryStore) captureIAMPage(ctx context.Context, typ string, ids []string, ancestors bool) (map[string][]domain.MirrorObject, error) {
	if err := s.check(s.sequence.binding); err != nil {
		return nil, err
	}
	source := s.sequence.parents.source
	if err := s.captureSourcePage(ctx, resourceSourceIAMObject, typ, ids); err != nil {
		return nil, err
	}
	if typ == "iam.user" {
		if err := s.captureSourcePage(ctx, resourceSourceUserMemberships, typ, ids); err != nil {
			return nil, err
		}
	}
	if !ancestors || len(ids) == 0 {
		return nil, nil
	}
	if err := chargeNativePolicyBudget(source.budget, 0, 1); err != nil {
		return nil, err
	}
	// Apply the point lookup's joins and depth order to the whole page.
	rows, err := s.tx.Query(ctx, `SELECT pe.object_id,m.object_type,m.object_id,m.parent_project_id,
        COALESCE(NULLIF(m.parent_account_id,''),pj.account_id,''),m.labels,m.access_labels
    FROM kaname.catalog_resource co
    JOIN kaname.resource_parent_edge pe ON pe.object_type=co.object_type AND pe.object_id=ANY($2::text[])
    JOIN kaname.catalog_resource cp ON cp.object_type=pe.parent_type AND cp.live
    JOIN kaname.resource_mirror m ON m.object_type=cp.dotted AND m.object_id=pe.parent_id
    LEFT JOIN kaname.projects pj ON pj.id=m.parent_project_id
    WHERE co.dotted=$1 AND co.live
    ORDER BY pe.object_id,pe.depth LIMIT $3`, typ, ids, source.budget.RemainingRows()+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string][]domain.MirrorObject)
	for rows.Next() {
		if err = chargeNativePolicyBudget(source.budget, 1, 0); err != nil {
			return nil, err
		}
		var child, account string
		var obj domain.MirrorObject
		if err = rows.Scan(&child, &obj.ObjectType, &obj.ObjectID, &obj.ParentProjectID, &account, &obj.Labels, &obj.AccessLabels); err != nil {
			return nil, err
		}
		obj.ParentAccountIDs = singletonAccount(account)
		if len(obj.AccessLabels) == 0 {
			obj.AccessLabels = nil
		}
		result[child] = append(result[child], obj)
	}
	return result, rows.Err()
}

// Capture the same versioned rows as resourceSourceCapture.read. Keeping an
// empty entry for each requested key preserves absence as well as presence.
func (s *bindingInventoryStore) captureSourcePage(ctx context.Context, kind resourceSourceKind, typ string, ids []string) error {
	spec, known := iamDirectScanSpecs[typ]
	if !known || typ == "iam.group" || len(ids) > bindingStagePage {
		return kaname.ErrSourceUnconfirmed
	}
	table, column := spec.table, "id"
	if kind == resourceSourceUserMemberships && typ == "iam.user" {
		table, column = "kaname.memberships", "user_id"
	} else if kind != resourceSourceIAMObject {
		return kaname.ErrSourceUnconfirmed
	}
	capture := s.sequence.parents.source
	pending := make(map[string][]resourceSourceRow, len(ids))
	keys := make([]string, 0, len(ids))
	for _, id := range ids {
		if !nativeQuestionToken(id) {
			return kaname.ErrSourceUnconfirmed
		}
		if _, captured := capture.entries[resourceSourceKey{kind: kind, typ: typ, id: id}]; !captured {
			pending[id] = nil
			keys = append(keys, id)
		}
	}
	if len(keys) == 0 {
		return ctx.Err()
	}
	if err := chargeNativePolicyBudget(capture.budget, 0, 1); err != nil {
		return err
	}
	// Table and column names come from the closed IAM source plan above.
	query := `SELECT r.` + column + `,jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text,to_jsonb(r)::text
    FROM ` + table + ` r WHERE r.` + column + `=ANY($1::text[]) LIMIT $2`
	rows, err := s.tx.Query(ctx, query, keys, capture.budget.RemainingRows()+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err = chargeNativePolicyBudget(capture.budget, 1, 0); err != nil {
			return err
		}
		var id, state, value string
		if err = rows.Scan(&id, &state, &value); err != nil {
			return err
		}
		values, requested := pending[id]
		if !requested || state == "" || !json.Valid([]byte(value)) {
			return kaname.ErrSourceUnconfirmed
		}
		pending[id] = append(values, resourceSourceRow{state: state, value: json.RawMessage(value)})
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for id, values := range pending {
		capture.entries[resourceSourceKey{kind: kind, typ: typ, id: id}] = values
	}
	return ctx.Err()
}
