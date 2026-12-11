// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type registrationReceiptRetirement struct {
	registrationProgramCoordinate
	Relation string `json:"relation"`
	Subject  string `json:"subject"`
	Through  string `json:"delete_through"`
}

// A new source version cannot resurrect an Iori ID. This check follows the
// current account gate and the signed recheck of the exact prior scope and
// tuple. Only a current installation assignment for this Project and type
// can learn this refusal before Grant. It authorizes no registration effect.
func (s *resourceRegistrationStage) refuseRetiredIoriReplay(ctx context.Context, w *authorityWriteTx, program registrationSemanticProgram) error {
	p := s.registration
	if !p.hasExactRetiredIoriReplay(program) {
		return nil
	}
	_, scoped, err := s.installation.current(ctx, w, domain.AccountID(p.row.ParentAccountID), p.row.ParentProjectID, p.row.ObjectType)
	if err != nil || !scoped {
		return err
	}
	if err := chargeNativePolicyBudget(s.source.budget, 1, 1); err != nil {
		return err
	}
	const query = `SELECT EXISTS (SELECT FROM kaname.iori_registration_lifecycle_read($1,$2) j
 WHERE j.project_id=$3 AND j.account_id=$4 AND j.retired_through IS NOT NULL)`
	var retired bool
	if err := w.tx.QueryRow(ctx, query, p.row.ObjectType, p.row.ObjectID, p.row.ParentProjectID, p.row.ParentAccountID).Scan(&retired); err != nil {
		return err
	}
	if retired {
		return kaname.ErrIoriRegistrationRetired
	}
	return nil
}

func (p *resourceRegistrationPreparation) hasExactRetiredIoriReplay(program registrationSemanticProgram) bool {
	if p == nil || p.input.Action != kaname.ResourceDecisionRegister || !p.catalog.live || !p.module.valid() ||
		p.module.catalogModule != "iori" || p.catalog.identity.Module != "iori" || !p.catalog.policy.PermanentProject ||
		program.WithdrawalCustody != nil || string(program.Before.Mirror) != "null" || len(program.Before.Scopes) != 1 ||
		len(p.oldScopes) != 1 || len(p.newScopes) != 1 || p.bindingRefuses {
		return false
	}
	coordinate := registrationProgramCoordinate{Type: p.catalog.identity.ObjectType, ID: p.row.ObjectID}
	before := program.Before.Scopes[0]
	account, project := p.row.ParentAccountID, p.row.ParentProjectID
	expected := domain.ContainerScope{Registered: true, AccountID: account, ProjectID: project}
	if before.registrationProgramCoordinate != coordinate || before.Account != account || before.Project != project ||
		p.oldScopes[0] != expected || p.newScopes[0] != expected || p.row.ObjectType != p.catalog.identity.Dotted ||
		domain.ScopeAccount.ValidateAgainst("account", account) != nil || domain.ScopeProject.ValidateAgainst("project", project) != nil {
		return false
	}
	if _, valid := kaname.NewRegistrationTarget(coordinate.Type, coordinate.ID); !valid {
		return false
	}
	for _, marker := range program.Before.Retirements {
		if marker.registrationProgramCoordinate == coordinate && marker.Relation == p.input.Tuple.Relation &&
			marker.Subject == p.input.Tuple.User {
			through, err := time.Parse(time.RFC3339Nano, marker.Through)
			return err == nil && !through.IsZero()
		}
	}
	return false
}

type registrationReceiptPublication struct {
	registrationProgramCoordinate
	Published *bool  `json:"published"`
	Version   string `json:"source_version"`
}

type ordinaryRegistrationExternalState struct {
	coordinate  domain.ScopeAnchor
	mirror      *registrationProgramMirror
	scopes      []registrationProgramScope
	receipts    []registrationProgramReceipt
	retirements []registrationReceiptRetirement
	publication *registrationReceiptPublication
	module      string
}

type registrationExternalGrantKey struct {
	source granteffect.Direct
	scope  domain.ScopeAnchor
}

func (c *ordinaryRegistrationEffectCensus) compileExternalReceipts(ctx context.Context, program registrationSemanticProgram) error {
	t := c.recipients.topology
	for _, key := range t.ordered {
		if err := ctx.Err(); err != nil {
			return err
		}
		node := t.nodes[key]
		if (key != t.coordinate && domain.FeedSourceForType(node.object.ObjectType) != domain.FeedMirror) ||
			(!c.before[key] && !c.after[key]) {
			continue
		}
		old, err := c.readExternalRegistrationState(key, node)
		if err != nil {
			return err
		}
		next := old
		if key == t.coordinate {
			if err := selectOrdinaryRegistrationStates(&old, &next, program); err != nil {
				return err
			}
		}
		oldGrants, err := c.externalRegistrationGrants(old)
		if err != nil {
			return err
		}
		nextGrants, err := c.externalRegistrationGrants(next)
		if err != nil {
			return err
		}
		grants := slices.Collect(maps.Keys(oldGrants))
		for key := range nextGrants {
			if !oldGrants[key] {
				grants = append(grants, key)
			}
		}
		slices.SortFunc(grants, func(a, b registrationExternalGrantKey) int {
			if order := cmp.Compare(a.source.SourceID, b.source.SourceID); order != 0 {
				return order
			}
			if order := cmp.Compare(a.scope.Type, b.scope.Type); order != 0 {
				return order
			}
			return cmp.Compare(a.scope.ID, b.scope.ID)
		})
		for _, grant := range grants {
			tuple := registrationFoldSource{MembershipTuple: initialRelationTuple(grant.source)}
			if err := c.addDirectEffect(grant.source, grant.scope, nil, oldGrants[grant] && c.foldedBefore[tuple], nextGrants[grant], false); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (c *ordinaryRegistrationEffectCensus) readExternalRegistrationState(key domain.ScopeAnchor, node *ordinaryRegistrationTopologyNode) (ordinaryRegistrationExternalState, error) {
	t, source := c.recipients.topology, c.recipients.source
	state := ordinaryRegistrationExternalState{coordinate: key, module: node.policy.Module}
	typ := node.object.ObjectType
	if key == t.coordinate {
		typ = t.root.Type
	}
	mirrors, err := ordinaryRegistrationReadRows[registrationProgramMirror](source, resourceSourceMirror, domain.ScopeAnchor{Type: typ, ID: key.ID})
	if err != nil || len(mirrors) > 1 {
		return state, kaname.ErrSourceUnconfirmed
	}
	if len(mirrors) == 1 {
		state.mirror = &mirrors[0]
		if state.mirror.Type != typ || state.mirror.ID != key.ID {
			return state, kaname.ErrSourceUnconfirmed
		}
	}
	state.scopes, err = ordinaryRegistrationReadRows[registrationProgramScope](source, resourceSourceRegistrationScopes, key)
	if err != nil {
		return state, err
	}
	state.receipts, err = ordinaryRegistrationReadRows[registrationProgramReceipt](source, resourceSourceObjectReceipts, key)
	if err != nil {
		return state, err
	}
	state.retirements, err = ordinaryRegistrationReadRows[registrationReceiptRetirement](source, resourceSourceObjectRetirement, key)
	if err != nil {
		return state, err
	}
	publications, err := ordinaryRegistrationReadRows[registrationReceiptPublication](source, resourceSourceObjectPublication, key)
	if err != nil || len(publications) > 1 {
		return state, kaname.ErrSourceUnconfirmed
	}
	if len(publications) == 1 {
		state.publication = &publications[0]
	}
	return state, nil
}

func ordinaryRegistrationReadRows[T any](source *resourceSourceCapture, kind resourceSourceKind, key domain.ScopeAnchor) ([]T, error) {
	rows, complete := source.entries[resourceSourceKey{kind: kind, typ: key.Type, id: key.ID}]
	if !complete {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return resourceDecodeRows[T](rows)
}

func selectOrdinaryRegistrationStates(old, next *ordinaryRegistrationExternalState, program registrationSemanticProgram) error {
	var oldMirror, nextMirror *registrationProgramMirror
	if json.Unmarshal(program.Before.Mirror, &oldMirror) != nil || json.Unmarshal(program.After.Mirror, &nextMirror) != nil ||
		!sameRegistrationMirrorProjection(old.mirror, oldMirror) ||
		(oldMirror != nil && oldMirror.Version != old.mirror.Version) {
		return kaname.ErrAuthorityClassificationChanged
	}
	// This predicate has already matched its full row generations in RC.
	// Use the final versions and eligibility from the signed program.
	old.mirror, next.mirror = oldMirror, nextMirror
	old.scopes, next.scopes = program.Before.Scopes, program.After.Scopes
	old.receipts, next.receipts = program.Before.Receipts, program.After.Receipts
	for _, image := range program.Images {
		if image.Table != "resource_registration_retirement" {
			continue
		}
		var removed registrationReceiptRetirement
		if json.Unmarshal(image.Old, &removed) != nil || removed.Type != old.coordinate.Type || removed.ID != old.coordinate.ID ||
			!registrationProgramTimestampValid(removed.Through) {
			return kaname.ErrSourceUnconfirmed
		}
		found := false
		kept := make([]registrationReceiptRetirement, 0, len(next.retirements))
		for _, candidate := range next.retirements {
			if candidate == removed {
				found = true
				continue
			}
			kept = append(kept, candidate)
		}
		if !found {
			return kaname.ErrAuthorityClassificationChanged
		}
		next.retirements = kept
	}
	return nil
}

func (c *ordinaryRegistrationEffectCensus) externalRegistrationGrants(state ordinaryRegistrationExternalState) (map[registrationExternalGrantKey]bool, error) {
	out := make(map[registrationExternalGrantKey]bool)
	if state.mirror == nil {
		return out, nil
	}
	if !c.work.Charge(len(state.scopes) + len(state.receipts) + len(state.retirements)) {
		return nil, kaname.ErrSourceReadLimit
	}
	coordinate := registrationProgramCoordinate{Type: state.coordinate.Type, ID: state.coordinate.ID}
	scopes := make(map[[2]string]bool, len(state.scopes))
	for _, scope := range state.scopes {
		key := [2]string{scope.Project, scope.Account}
		if scope.registrationProgramCoordinate != coordinate || scopes[key] {
			return nil, kaname.ErrSourceUnconfirmed
		}
		scopes[key] = true
	}
	retirements := make(map[[2]string]string, len(state.retirements))
	for _, retirement := range state.retirements {
		key := [2]string{retirement.Relation, retirement.Subject}
		if retirement.registrationProgramCoordinate != coordinate || retirements[key] != "" ||
			!registrationProgramTimestampValid(retirement.Through) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		retirements[key] = retirement.Through
	}
	seen := make(map[[4]string]bool)
	for _, receipt := range state.receipts {
		if receipt.registrationProgramCoordinate != coordinate || receipt.Active == nil || receipt.Versionless == nil ||
			receipt.Invalidation == nil || !registrationProgramTimestampValid(receipt.Version) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		if !*receipt.Active {
			continue
		}
		subject := domain.Subject{Type: receipt.SubjectType, ID: receipt.SubjectID}
		typed := domain.ProducerReceipt{
			Kind: receipt.Kind, Module: receipt.Module, CatalogType: receipt.CatalogType, ObjectType: coordinate.Type,
			ObjectID: coordinate.ID, Relation: receipt.Relation, Subject: subject, ConditionName: receipt.Condition,
			ConditionParameters: receipt.Params, Scopes: receipt.Scopes,
		}
		if typed.Validate() != nil || receipt.Module != state.module || receipt.CatalogType != state.mirror.Type ||
			receipt.Receipt != 1 || *receipt.Invalidation != "" {
			return nil, kaname.ErrSourceUnconfirmed
		}
		key := [4]string{receipt.Kind, receipt.Module, receipt.Relation, domain.FGASubjectRef(string(subject.Type), string(subject.ID))}
		if seen[key] {
			return nil, kaname.ErrSourceUnconfirmed
		}
		seen[key] = true
		switch receipt.Kind {
		case domain.RegistrationOwnerReceipt:
			if !registrationReceiptVersionEligible(state.mirror, receipt) ||
				registrationRetirementCovers(retirements[[2]string{key[2], key[3]}], receipt.Version) {
				continue
			}
		case domain.PublicationReceipt:
			published := state.publication
			if published == nil || published.registrationProgramCoordinate != coordinate || published.Published == nil ||
				!*published.Published || published.Version != receipt.Version {
				return nil, kaname.ErrSourceUnconfirmed
			}
		default:
			return nil, kaname.ErrSourceUnconfirmed
		}
		actual := make(map[[2]string]bool, len(receipt.Scopes))
		for _, scope := range receipt.Scopes {
			actual[[2]string{scope.ProjectID, scope.AccountID}] = true
		}
		if !maps.Equal(actual, scopes) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		source := granteffect.Direct{
			SourceID:   strings.Join([]string{receipt.Kind, receipt.Module, coordinate.Type, coordinate.ID, receipt.Relation, key[3]}, ":"),
			ObjectType: coordinate.Type, ObjectID: coordinate.ID, Relation: receipt.Relation, Recipient: subject,
		}
		for _, scope := range receipt.Scopes {
			anchor := domain.ScopeAnchor{Type: "account", ID: scope.AccountID}
			if scope.ProjectID != "" {
				anchor = domain.ScopeAnchor{Type: "project", ID: scope.ProjectID}
			}
			if !c.work.Charge(1) {
				return nil, kaname.ErrSourceReadLimit
			}
			out[registrationExternalGrantKey{source: source, scope: anchor}] = true
		}
	}
	return out, nil
}

func registrationRetirementCovers(through, version string) bool {
	if through == "" {
		return false
	}
	if through == "infinity" || version == "-infinity" {
		return true
	}
	if through == "-infinity" || version == "infinity" {
		return false
	}
	a, errA := time.Parse(time.RFC3339Nano, through)
	b, errB := time.Parse(time.RFC3339Nano, version)
	return errA == nil && errB == nil && !a.Before(b)
}
