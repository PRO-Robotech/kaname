// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// Only the owner-held ordinary registration program can supply this receipt.
// The runtime has no separate read or write access to its storage.
type registrationWithdrawalCustody struct {
	registrationProgramCoordinate
	Project        string `json:"project_id"`
	Account        string `json:"account_id"`
	CatalogType    string `json:"catalog_type"`
	RemovedVersion string `json:"removed_version"`
	DeleteThrough  string `json:"delete_through"`
}

func sameRegistrationWithdrawalCustody(a, b *registrationWithdrawalCustody) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (c *ordinaryRegistrationRecipients) confirmWithdrawalCustody(tuple service.RelationTuple,
	program registrationSemanticProgram,
) (*registrationWithdrawalCustody, error) {
	witness := program.WithdrawalCustody
	if witness == nil {
		return nil, nil
	}
	if c == nil || c.initialRegistrationCapture == nil || c.initialRegistrationBindingCensus == nil ||
		c.registration == nil || c.registration.parents == nil || c.topology == nil || c.source == nil || !c.source.sealed ||
		!witness.matchesRegistration(c.registration, tuple, program) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	catalog := c.registration.parents.catalogs[witness.Type]
	selected, found := catalog.selected()
	if !found || selected.identity != c.registration.catalog.identity || !selected.live ||
		slices.ContainsFunc(catalog.rows, func(row resourceCatalogRow) bool {
			return row.identity.ObjectType != witness.Type || row.policy.PermanentProject || row.projectBindingsHeld
		}) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	root := c.topology.nodes[c.topology.coordinate]
	if root == nil || !sameRegistrationFactCensus(root.facts, program.Before.Facts) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	// Compare the signed witness against the same repeatable-read sources
	// that the ordinary runner rechecks under its write fence.
	key := c.topology.coordinate
	bindings, captured := c.source.entries[resourceSourceKey{kind: resourceSourceProjectBinding, typ: key.Type, id: key.ID}]
	if !captured || len(bindings) != 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	mirrors, err := ordinaryRegistrationReadRows[registrationProgramMirror](c.source, resourceSourceMirror,
		domain.ScopeAnchor{Type: witness.CatalogType, ID: witness.ID})
	if err != nil || len(mirrors) != 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	scopes, err := ordinaryRegistrationReadRows[registrationProgramScope](c.source, resourceSourceRegistrationScopes, key)
	if err != nil || !slices.Equal(scopes, program.Before.Scopes) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	retirements, err := ordinaryRegistrationReadRows[registrationReceiptRetirement](c.source, resourceSourceObjectRetirement, key)
	if err != nil || !witness.hasRetirement(retirements) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	copy := *witness
	return &copy, nil
}

func (w registrationWithdrawalCustody) matchesRegistration(p *resourceRegistrationPreparation, tuple service.RelationTuple,
	program registrationSemanticProgram,
) bool {
	if p.input.Action != kaname.ResourceDecisionRegister || !p.catalog.live || p.catalog.policy.PermanentProject ||
		p.catalog.projectBindingsHeld || p.bindingRefuses ||
		w.Type != p.catalog.identity.ObjectType || w.CatalogType != p.catalog.identity.Dotted || w.CatalogType != p.row.ObjectType ||
		w.ID != p.row.ObjectID || tuple.Object != w.Type+":"+w.ID || tuple.Relation != "project" || tuple.User != p.input.Tuple.User ||
		len(p.oldScopes) != 1 || len(p.newScopes) != 1 || len(program.Before.Scopes) != 1 || len(program.After.Scopes) != 1 {
		return false
	}
	before, after := program.Before.Scopes[0], program.After.Scopes[0]
	if before != (registrationProgramScope{registrationProgramCoordinate: w.registrationProgramCoordinate, Project: w.Project, Account: w.Account}) ||
		after.registrationProgramCoordinate != w.registrationProgramCoordinate || before.Project == after.Project || tuple.User != "project:"+after.Project {
		return false
	}
	for i, held := range []registrationProgramScope{before, after} {
		captured := [2]domain.ContainerScope{p.oldScopes[0], p.newScopes[0]}[i]
		if captured != (domain.ContainerScope{Registered: true, ProjectID: held.Project, AccountID: held.Account}) ||
			domain.ScopeProject.ValidateAgainst("project", held.Project) != nil || domain.ScopeAccount.ValidateAgainst("account", held.Account) != nil {
			return false
		}
	}
	if string(program.Before.Mirror) != "null" || string(program.Before.Binding) != "null" || string(program.After.Binding) != "null" ||
		program.Before.Edges == nil || program.Before.Facts == nil || program.Before.Pointers == nil || program.Before.Receipts == nil ||
		len(program.Before.Edges) != 0 || len(program.Before.Facts) != 0 || !w.hasRetirement(program.Before.Retirements) ||
		slices.ContainsFunc(program.Before.Pointers, func(p registrationProgramPointer) bool { return p.Active == nil || *p.Active }) ||
		slices.ContainsFunc(program.Before.Receipts, func(r registrationProgramReceipt) bool { return r.Active == nil || *r.Active }) {
		return false
	}
	cutoff, cutoffErr := time.Parse(time.RFC3339Nano, w.DeleteThrough)
	removed, removedErr := time.Parse(time.RFC3339Nano, w.RemovedVersion)
	version := p.row.SourceVersion.UTC().Truncate(time.Microsecond)
	if cutoffErr != nil || removedErr != nil || cutoff.IsZero() || removed.IsZero() || removed.After(cutoff) || !version.After(cutoff) {
		return false
	}
	var mirror *registrationProgramMirror
	if json.Unmarshal(program.After.Mirror, &mirror) != nil || mirror == nil || mirror.Type != w.CatalogType || mirror.ID != w.ID ||
		(mirror.Project != "" && mirror.Project != after.Project) || (mirror.Account != "" && mirror.Account != after.Account) {
		return false
	}
	current, err := time.Parse(time.RFC3339Nano, mirror.Version)
	if err != nil || !current.Equal(version) || !w.hasPhysicalTransfer(program.Images, before, after, mirror) {
		return false
	}
	oldFact, newFact, err := registrationFoldProjection(w.registrationProgramCoordinate, tuple, program.Before.Facts, program.FoldImages)
	return err == nil && oldFact == nil && newFact != nil && *newFact.Condition == "" && len(newFact.Params) == 0
}

func (w registrationWithdrawalCustody) hasRetirement(retirements []registrationReceiptRetirement) bool {
	cutoff, err := time.Parse(time.RFC3339Nano, w.DeleteThrough)
	if err != nil {
		return false
	}
	matches := 0
	for _, retirement := range retirements {
		if retirement.registrationProgramCoordinate == w.registrationProgramCoordinate && retirement.Relation == "project" &&
			retirement.Subject == "project:"+w.Project {
			through, err := time.Parse(time.RFC3339Nano, retirement.Through)
			if err != nil || !through.Equal(cutoff) {
				return false
			}
			matches++
		}
	}
	return matches == 1
}

func (w registrationWithdrawalCustody) hasPhysicalTransfer(images []registrationProgramImage,
	before, after registrationProgramScope, mirror *registrationProgramMirror,
) bool {
	mirrorInserts, scopeDeletes, scopeInserts := 0, 0, 0
	for _, image := range images {
		switch image.Table {
		case "resource_mirror":
			var row registrationProgramMirror
			if image.Required == nil || !*image.Required || image.Operation != "INSERT" || string(image.Old) != "null" ||
				json.Unmarshal(image.New, &row) != nil || row.Version != mirror.Version || !sameRegistrationMirrorProjection(&row, mirror) {
				return false
			}
			mirrorInserts++
		case "resource_registration_scope":
			var prior, next *registrationProgramScope
			if image.Required == nil || !*image.Required || json.Unmarshal(image.Old, &prior) != nil || json.Unmarshal(image.New, &next) != nil {
				return false
			}
			switch {
			case image.Operation == "DELETE" && prior != nil && *prior == before && next == nil:
				scopeDeletes++
			case image.Operation == "INSERT" && prior == nil && next != nil && *next == after:
				scopeInserts++
			default:
				return false
			}
		case "resource_registration_retirement":
			// Existing ordinary classification checks the requested NEW tuple.
			// The former home's independent cutoff is never body authority.
			var retirement registrationReceiptRetirement
			if json.Unmarshal(image.Old, &retirement) != nil || (retirement.Relation == "project" && retirement.Subject == "project:"+w.Project) {
				return false
			}
		}
	}
	return mirrorInserts == 1 && scopeDeletes == 1 && scopeInserts == 1
}

// The admission tuple and captured project/account sources establish the
// native authority path even if both optional mirror claims were omitted.
// Leave the mirror's separate selector containment as read from storage.
func (w registrationWithdrawalCustody) destinationAccount(next *granteffect.ResourceRegistrationImage,
	scope registrationProgramScope,
) (domain.ScopeAnchor, bool) {
	project := domain.ScopeAnchor{Type: "project", ID: scope.Project}
	account := domain.ScopeAnchor{Type: "account", ID: scope.Account}
	if next == nil || scope.registrationProgramCoordinate != w.registrationProgramCoordinate || scope.Project == w.Project ||
		domain.ScopeProject.ValidateAgainst(project.Type, project.ID) != nil || domain.ScopeAccount.ValidateAgainst(account.Type, account.ID) != nil {
		return domain.ScopeAnchor{}, false
	}
	projectHop := authzmodel.EffectHop{From: w.Type, Pointer: "project", To: "project"}
	accountHop := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	if !slices.ContainsFunc(next.Ancestors, func(parent granteffect.RegistrationAncestor) bool {
		return len(parent.Path) == 1 && parent.Path[0] == projectHop && parent.Object.ObjectType == domain.ScopeTypeProjectDotted &&
			parent.Object.ObjectID == project.ID && parent.Object.IsContainedIn(account)
	}) || !slices.ContainsFunc(next.Ancestors, func(owner granteffect.RegistrationAncestor) bool {
		return len(owner.Path) == 2 && owner.Path[0] == projectHop && owner.Path[1] == accountHop &&
			owner.Object.ObjectType == domain.ScopeTypeAccountDotted && owner.Object.ObjectID == account.ID && owner.Object.IsContainedIn(account)
	}) {
		return domain.ScopeAnchor{}, false
	}
	return account, true
}
