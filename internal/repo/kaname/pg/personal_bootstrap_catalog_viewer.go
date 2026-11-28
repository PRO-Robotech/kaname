// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// The original catalog reader from 0001_initial, migrated from user:* to
// system_class:authenticated by 20261015120000.
const personalBootstrapCatalogViewerID = "acbc5d32d66fc8dc4952"

func personalBootstrapCatalogViewerSource() granteffect.Direct {
	return granteffect.Direct{
		SourceID: personalBootstrapCatalogViewerID, ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "viewer",
		Recipient: domain.Subject{Type: domain.SubjectTypeSystemClass, ID: domain.ClassAuthenticated},
	}
}

// Prove the physical source before excluding it from the global residue census.
// The common source cache retains both positive and negative reads for Recheck.
func capturePersonalBootstrapCatalogViewer(ctx context.Context, p *resourceParentCapture) (bool, error) {
	src := personalBootstrapCatalogViewerSource()
	read := func(kind resourceSourceKind) ([]resourceSourceRow, error) {
		return p.source.read(ctx, p.tx, resourceSourceKey{kind: kind, typ: "binding", id: src.SourceID})
	}
	root, err := read(resourceSourceBinding)
	if err != nil {
		return false, err
	}
	ledger, err := read(resourceSourceBindingLedger)
	if err != nil {
		return false, err
	}
	members, err := read(resourceSourceBindingMembers)
	if err != nil {
		return false, err
	}
	if len(root) > 1 || len(members) != 0 {
		return false, kaname.ErrSourceUnconfirmed
	}
	var binding domain.AccessBinding
	if len(root) == 1 {
		binding, err = resourceCapturedBinding(root[0].value)
		if err != nil {
			return false, kaname.ErrSourceUnconfirmed
		}
	}
	if len(root) == 0 || (binding.Status == domain.AccessBindingStatusRevoked && binding.RevokedAt != nil) {
		if len(ledger) != 0 {
			return false, kaname.ErrSourceUnconfirmed
		}
		// The residue census still rejects a class fact surviving retirement.
		return false, nil
	}
	shape, err := resourceDecodeRows[struct {
		RoleID       *domain.RoleID  `json:"role_id"`
		Target       map[string]bool `json:"target"`
		TargetDigest string          `json:"target_digest"`
	}](root)
	if err != nil || shape[0].RoleID != nil || len(shape[0].Target) != 1 || !shape[0].Target["allInScope"] || shape[0].TargetDigest != "all" ||
		string(binding.ID) != src.SourceID ||
		string(binding.ResourceType) != src.ObjectType || binding.ResourceID != src.ObjectID || binding.Scope != domain.ScopeCluster ||
		binding.Status != domain.AccessBindingStatusActive || binding.ExpiresAt != nil || binding.RevokedAt != nil ||
		binding.RevokedByUserID != nil || binding.RevocationReason != domain.RevocationReasonNone || binding.DelegationID != "" ||
		binding.GrantedByUserID != "" || !binding.System || !binding.DeletionProtection || binding.GrantedRelation != src.Relation {
		return false, kaname.ErrSourceUnconfirmed
	}
	children, err := read(resourceSourceBindingSubjects)
	if err != nil {
		return false, err
	}
	subjects, err := resourceDecodeRows[struct {
		BindingID    domain.AccessBindingID `json:"binding_id"`
		Type         domain.SubjectType     `json:"subject_type"`
		ID           domain.SubjectID       `json:"subject_id"`
		Ordinal      *int                   `json:"ordinal"`
		ResourceType string                 `json:"resource_type"`
		ResourceID   string                 `json:"resource_id"`
	}](children)
	if err != nil || len(subjects) != 1 {
		return false, kaname.ErrSourceUnconfirmed
	}
	subject := subjects[0]
	if subject.BindingID != binding.ID || subject.Type != src.Recipient.Type || subject.ID != src.Recipient.ID ||
		subject.Ordinal == nil || *subject.Ordinal != 0 || subject.ResourceType != src.ObjectType || subject.ResourceID != src.ObjectID {
		return false, kaname.ErrSourceUnconfirmed
	}
	binding.Subjects = []domain.Subject{{Type: subject.Type, ID: subject.ID}}
	if !bindingProjectionInSubjects(binding) {
		return false, kaname.ErrSourceUnconfirmed
	}
	tuple := initialRelationTuple(src)
	tuples, err := resourceDecodeRows[struct {
		selectorMoveLedgerHolder
		Source string `json:"source"`
	}](ledger)
	if err != nil || len(tuples) != 1 {
		return false, kaname.ErrSourceUnconfirmed
	}
	emitted := tuples[0]
	if emitted.Binding != binding.ID || emitted.Source != "binding" || emitted.MemberType != "" || emitted.MemberID != "" ||
		emitted.User != tuple.User || emitted.Relation != tuple.Relation || emitted.Object != tuple.Object {
		return false, kaname.ErrSourceUnconfirmed
	}
	rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: resourceSourcePointerFacts, typ: src.ObjectType, id: src.ObjectID})
	if err != nil {
		return false, err
	}
	facts, err := resourceDecodeRows[initialRegistrationFact](rows)
	if err != nil {
		return false, err
	}
	for _, fact := range facts {
		if fact.Subject == tuple.User && fact.Relation == tuple.Relation && fact.ObjectType == src.ObjectType && fact.ObjectID == src.ObjectID &&
			fact.Condition != nil && *fact.Condition == "" && fact.Params != nil && len(fact.Params) == 0 {
			// The folded tuple's primary key guarantees one row per coordinate.
			return true, nil
		}
	}
	return false, kaname.ErrSourceUnconfirmed
}

// Admission can add the built-in catalog lookup only. Compare the compiled
// scope and action as well as the full constraint, even for the canonical ID.
func isPersonalBootstrapCatalogViewerEffect(set granteffect.Set) bool {
	n, _, _ := set.Cost()
	if n != 1 {
		return false
	}
	src := personalBootstrapCatalogViewerSource()
	e := set.Effects()[0]
	if e.Kind != granteffect.Use || e.Type != src.ObjectType ||
		e.Action != (grantcoverage.Action{Kind: grantcoverage.Relation, Name: src.Relation}) ||
		e.Condition != (granteffect.Condition{}) || e.Anchor != (domain.ScopeAnchor{}) ||
		e.RoleID != "" || e.DefinitionID != "" || len(e.Constraints) != 1 ||
		e.Provenance.SourceID != src.SourceID || e.Provenance.Primitive != "direct_fact" {
		return false
	}
	c := e.Constraints[0]
	return c.Type == src.ObjectType && len(c.Path) == 0 && c.Within == nil &&
		c.Region.Objects.Kind == grantcoverage.ObjectIDs && slices.Equal(c.Region.Objects.IDs, []string{src.ObjectID}) &&
		c.Region.Creator == (grantcoverage.Creator{Kind: grantcoverage.AnyCreator}) &&
		len(c.Region.Labels) == 0 && len(c.Region.AccessLabels) == 0
}
