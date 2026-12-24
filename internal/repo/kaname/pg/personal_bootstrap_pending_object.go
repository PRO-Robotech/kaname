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
	hasLedger := len(ledger) > 0
	if len(members) == 0 || (hasLedger && (len(g.owners) != 1 || !g.oldAccountPointer)) ||
		!slices.EqualFunc(ledger, holders, func(a, b resourceSourceRow) bool {
			return a.state == b.state && bytes.Equal(a.value, b.value)
		}) {
		return kaname.ErrSourceUnconfirmed
	}
	if !g.work.Charge(1 + len(facts) + len(members) + len(ledger) + len(holders)) {
		return kaname.ErrSourceReadLimit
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
	if len(output.bindings) != len(output.selected) {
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
	var pendingOwner registrationCarrierKey
	pendingAdmins := make(map[registrationCarrierKey]bool)
	expectedFolded := make(map[domain.MembershipTuple]bool, len(folded))
	for _, input := range inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		binding := output.bindings[string(input.Binding.BindingID)]
		if !g.work.Charge(1 + len(binding.Subjects) + len(input.Desired) + len(input.Ledger)) {
			return kaname.ErrSourceReadLimit
		}
		// A project sweep can record a containment rejection between the
		// invitation and its confirmation. Recompute it against the unchanged
		// user projection. It must explain neither a tuple nor an old holder.
		if pendingRejectedProjectMember(input, binding, id) {
			continue
		}
		if !hasLedger {
			return kaname.ErrSourceUnconfirmed
		}
		switch binding.RoleID {
		case domain.OwnerRoleID:
			owner := g.owners[0].Recipient
			if pendingOwner.id != "" || len(binding.Subjects) != 1 || binding.Subjects[0] != owner {
				return kaname.ErrSourceUnconfirmed
			}
			pendingOwner = registrationCarrierKey{id: binding.ID, recipient: owner}
		case domain.ClusterAdminRoleID:
			if !g.pendingBuiltinAdminBinding(binding) {
				return kaname.ErrSourceUnconfirmed
			}
			for _, recipient := range binding.Subjects {
				if !g.oldAccountAdminRecipient(recipient) {
					return kaname.ErrSourceUnconfirmed
				}
				pendingAdmins[registrationCarrierKey{id: binding.ID, recipient: recipient}] = true
			}
		default:
			return kaname.ErrSourceUnconfirmed
		}
		if !pendingMaterializationMatches(input, binding, model+":"+id, expectedFolded) {
			return kaname.ErrSourceUnconfirmed
		}
	}
	if !maps.Equal(expectedFolded, folded) || (hasLedger && pendingOwner.id == "") {
		return kaname.ErrSourceUnconfirmed
	}
	if len(pendingAdmins) != 0 {
		account, present, err := g.parents.captureObjectProjectionFrom(ctx, "iam.account", string(g.in.PreviousAccount), resourceSourceIAMObject)
		if err != nil {
			return err
		}
		if !present {
			return kaname.ErrSourceUnconfirmed
		}
		g.oldAccount = account
	}
	// The same typed carriers must also explain the held account facts at
	// the signed decision time.
	g.pendingOwner, g.pendingAdmins = pendingOwner, pendingAdmins
	return nil
}

// pendingRejectedProjectMember recognizes the single wildcard rule of a
// project administrator. Both the persisted and recomputed decisions must
// reject this exact user. Keep the row in the snapshot for the held recheck.
func pendingRejectedProjectMember(input reconcile.CapturedObjectDiff, binding domain.AccessBinding, id string) bool {
	if binding.RoleID != domain.ClusterAdminRoleID || binding.Scope != domain.ScopeProject ||
		binding.ResourceType != "project" || binding.ResourceID == "" || binding.Status != domain.AccessBindingStatusActive ||
		binding.RevokedAt != nil || binding.GrantedRelation != "" || !binding.Target.AllInScope ||
		len(binding.Target.Resources) != 0 || !bindingProjectionInSubjects(binding) {
		return false
	}
	if !input.Binding.Active || input.Binding.BindingID != binding.ID || input.Binding.RoleID != string(binding.RoleID) ||
		input.Binding.Scope != scopeAnchorFor(binding) || !slices.Equal(input.Binding.Subjects, binding.Subjects) ||
		len(input.Ledger) != 0 || len(input.Current) != 1 || len(input.Desired) != 1 {
		return false
	}
	want := input.Desired[0]
	wildcard := domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}
	return want.Status == domain.VerificationRejected && len(want.Tuples) == 0 &&
		want.ObjectType == "iam.user" && want.ObjectID == id && want.RuleFP == wildcard.Fingerprint() &&
		input.Current[0] == (domain.TargetMember{BindingID: binding.ID, RoleID: binding.RoleID, RuleFP: want.RuleFP,
			ObjectType: want.ObjectType, ObjectID: id, VerificationStatus: domain.VerificationRejected})
}

func (g *personalBootstrapGrant) pendingBuiltinAdminBinding(binding domain.AccessBinding) bool {
	return binding.RoleID == domain.ClusterAdminRoleID && binding.Scope == domain.ScopeAccount &&
		scopeAnchorFor(binding) == g.previousAccountScope() && binding.Status == domain.AccessBindingStatusActive &&
		binding.RevokedAt == nil && binding.GrantedRelation == "" && binding.Target.AllInScope &&
		len(binding.Target.Resources) == 0 && bindingProjectionInSubjects(binding)
}

func pendingMaterializationMatches(input reconcile.CapturedObjectDiff, binding domain.AccessBinding, object string, folded map[domain.MembershipTuple]bool) bool {
	if !input.Binding.Active || input.Binding.BindingID != binding.ID || input.Binding.RoleID != string(binding.RoleID) ||
		!slices.Equal(input.Binding.Subjects, binding.Subjects) || len(input.Desired) == 0 ||
		len(input.Desired) != len(input.Current) {
		return false
	}
	members := make(map[domain.TargetMember]bool, len(input.Desired))
	tuples := make(map[reconcile.LedgerRow]bool, len(input.Ledger))
	subjects := make(map[string]bool, len(binding.Subjects))
	for _, recipient := range binding.Subjects {
		subjects[domain.FGASubjectRef(string(recipient.Type), string(recipient.ID))] = true
	}
	emitted := make(map[string]bool, len(subjects))
	for _, desired := range input.Desired {
		if desired.Status != domain.VerificationActive || len(desired.Tuples) == 0 {
			return false
		}
		member := domain.TargetMember{BindingID: binding.ID, RoleID: binding.RoleID, RuleFP: desired.RuleFP,
			ObjectType: desired.ObjectType, ObjectID: desired.ObjectID, VerificationStatus: desired.Status}
		if members[member] {
			return false
		}
		members[member] = true
		coord := reconcile.MemberCoord{ObjectType: desired.ObjectType, ObjectID: desired.ObjectID}
		for _, tuple := range desired.Tuples {
			if !subjects[tuple.User] || tuple.Object != object {
				return false
			}
			emitted[tuple.User] = true
			tuples[reconcile.LedgerRow{Member: coord, Tuple: tuple}] = true
			// Неупорядоченные выдачи хранят глаголы v_* только в ведомости.
			if !strings.HasPrefix(tuple.Relation, "v_") {
				folded[tuple] = true
			}
		}
	}
	for _, member := range input.Current {
		if !members[member] {
			return false
		}
		delete(members, member)
	}
	if len(tuples) != len(input.Ledger) || !maps.Equal(subjects, emitted) {
		return false
	}
	for _, row := range input.Ledger {
		if !tuples[row] {
			return false
		}
		delete(tuples, row)
	}
	return true
}
