// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func (g *personalBootstrapGrant) checkPendingObject(ctx context.Context) error {
	const dotted, model = "iam.user", "iam_user"
	id := string(g.in.UserID)
	read := func(kind resourceSourceKind, typ string) ([]resourceSourceRow, error) {
		return g.parents.source.read(ctx, g.tx, resourceSourceKey{kind: kind, typ: typ, id: id})
	}
	for _, predicate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{dotted, []resourceSourceKind{resourceSourceMirror}},
		{model, []resourceSourceKind{resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceRegistrationPointers, resourceSourceProjectBinding, resourceSourceObjectPublication, resourceSourceObjectReceipts, resourceSourceObjectRetirement}},
	} {
		for _, kind := range predicate.kinds {
			rows, err := read(kind, predicate.typ)
			if err != nil {
				return err
			}
			if len(rows) != 0 {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	rows, err := read(resourceSourcePointerFacts, model)
	if err != nil {
		return err
	}
	facts, err := resourceDecodeRows[initialRegistrationFact](rows)
	if err != nil {
		return err
	}
	folded := make(map[domain.MembershipTuple]bool)
	for _, f := range facts {
		if f.ObjectType != model || f.ObjectID != id || f.Condition == nil || *f.Condition != "" || f.Params == nil || len(f.Params) != 0 {
			return kaname.ErrSourceUnconfirmed
		}
		switch {
		case f.Relation == "subject" && f.Subject == "user:"+id:
		case f.Relation == "account" && f.Subject == "account:"+string(g.in.PreviousAccount):
			g.oldAccountPointer = true
		default:
			folded[domain.MembershipTuple{User: f.Subject, Relation: f.Relation, Object: model + ":" + id}] = true
		}
	}
	members, err := read(resourceSourceObjectMembers, dotted)
	if err != nil {
		return err
	}
	ledger, err := read(resourceSourceObjectLedger, dotted)
	if err != nil {
		return err
	}
	holders, err := read(resourceSourceFactLedgerHolders, model)
	if err != nil {
		return err
	}
	if len(members) == 0 && len(ledger) == 0 && len(holders) == 0 && len(folded) == 0 {
		return nil
	}
	// Each old tuple must have this same user as both its member coordinate
	// and its model object. Compare the two complete ledger predicates.
	if len(members) == 0 || len(ledger) == 0 || len(g.owners) != 1 || !g.oldAccountPointer ||
		!slices.EqualFunc(ledger, holders, func(a, b resourceSourceRow) bool {
			return a.state == b.state && bytes.Equal(a.value, b.value)
		}) {
		return kaname.ErrSourceUnconfirmed
	}
	sources, err := resourceDecodeRows[struct {
		Source string `json:"source"`
	}](ledger)
	if err != nil {
		return err
	}
	for _, row := range sources {
		if row.Source != "member" {
			return kaname.ErrSourceUnconfirmed
		}
	}

	capture, err := g.parents.catalog(ctx, dotted)
	if err != nil {
		return err
	}
	cat, ok := capture.selected()
	if !ok || len(capture.rows) != 1 || !cat.live || cat.identity.Dotted != dotted || cat.identity.ObjectType != model {
		return kaname.ErrSourceUnconfirmed
	}
	output, err := captureResourceOutput(ctx, g.parents, cat, id)
	if err != nil {
		return err
	}
	if len(output.bindings) != 1 || len(output.selected) != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	object, present, err := g.parents.captureObjectProjection(ctx, dotted, id)
	if err != nil {
		return err
	}
	if !present || !g.image.PreservesInviteUserProjection(object) {
		return kaname.ErrSourceUnconfirmed
	}
	raw := g.bundle.CanonicalCatalog()
	if !g.work.Charge(1 + len(raw)/64) {
		return kaname.ErrSourceReadLimit
	}
	var halves catalog.Halves
	if err := json.Unmarshal(raw, &halves); err != nil {
		return kaname.ErrSourceUnconfirmed
	}
	catalogFacts, err := catalog.NewFacts(halves)
	if err != nil {
		return err
	}
	inputs, err := output.coordinateDiffInputs(ctx, g.parents, catalogFacts, object, true, nil, false)
	if err != nil {
		return err
	}
	owner := g.owners[0].Recipient
	if len(inputs) != 1 || !pendingOwnerMaterializationMatches(inputs[0], owner, model+":"+id, folded) {
		return kaname.ErrSourceUnconfirmed
	}
	// Authorize still requires the same permanent owner and typed recipient
	// to explain the held OLD account fact at the signed decision time.
	g.pendingOwner = registrationCarrierKey{id: inputs[0].Binding.BindingID, recipient: owner}
	return nil
}

func pendingOwnerMaterializationMatches(input reconcile.CapturedObjectDiff, owner domain.Subject, object string, folded map[domain.MembershipTuple]bool) bool {
	binding := input.Binding
	if !binding.Active || binding.RoleID != string(domain.OwnerRoleID) || len(binding.Subjects) != 1 ||
		binding.Subjects[0] != owner || len(input.Desired) != len(input.Current) {
		return false
	}
	members := make(map[domain.TargetMember]bool, len(input.Desired))
	tuples := make(map[domain.MembershipTuple]bool)
	expectedFolded := make(map[domain.MembershipTuple]bool)
	subject := domain.FGASubjectRef(string(owner.Type), string(owner.ID))
	for _, desired := range input.Desired {
		if desired.Status != domain.VerificationActive || len(desired.Tuples) == 0 {
			return false
		}
		member := domain.TargetMember{BindingID: binding.BindingID, RoleID: domain.OwnerRoleID, RuleFP: desired.RuleFP,
			ObjectType: desired.ObjectType, ObjectID: desired.ObjectID, VerificationStatus: desired.Status}
		if members[member] {
			return false
		}
		members[member] = true
		for _, tuple := range desired.Tuples {
			if tuple.User != subject || tuple.Object != object {
				return false
			}
			tuples[tuple] = true
			// Неупорядоченные выдачи хранят глаголы v_* только в ведомости.
			if !strings.HasPrefix(tuple.Relation, "v_") {
				expectedFolded[tuple] = true
			}
		}
	}
	for _, member := range input.Current {
		if !members[member] {
			return false
		}
		delete(members, member)
	}
	if len(tuples) != len(input.Ledger) || !maps.Equal(expectedFolded, folded) {
		return false
	}
	for _, row := range input.Ledger {
		if !tuples[row.Tuple] {
			return false
		}
		delete(tuples, row.Tuple)
	}
	return true
}
