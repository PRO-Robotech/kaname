// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// The publication row is the owner's ordering watermark. Equal access from
// another carrier cannot substitute for the existing publication's own receipt.
type publicationWatermark struct {
	Published bool   `json:"published"`
	Version   string `json:"source_version"`
}

type resourcePublicationGrant struct {
	stage  *resourceRegistrationStage
	plan   *policyPlan
	scopes []domain.ScopeAnchor
	old    domain.MirrorObject
	writer *authorityWriteTx
}

// RR classification chooses the executor pool. The private program repeats it
// after locking the catalog, exact object sources, and saved hierarchy.
func (p *resourceRegistrationPreparation) publicationExpansion() (bool, error) {
	id, typ := p.row.ObjectID, p.catalog.identity.ObjectType
	entries := p.parents.source.entries
	key := func(kind resourceSourceKind) resourceSourceKey {
		return resourceSourceKey{kind: kind, typ: typ, id: id}
	}
	publications, err := resourceDecodeRows[publicationWatermark](entries[key(resourceSourceObjectPublication)])
	if err != nil || len(publications) > 1 {
		return false, kaname.ErrSourceUnconfirmed
	}
	if len(publications) == 0 {
		return true, nil
	}
	old := publications[0]
	if old.Version != "-infinity" {
		at, err := time.Parse(time.RFC3339Nano, old.Version)
		if err != nil && old.Version != "infinity" {
			return false, kaname.ErrSourceUnconfirmed
		}
		if old.Version == "infinity" || !p.row.SourceVersion.UTC().Truncate(time.Microsecond).After(at) {
			return false, nil
		}
	}
	if !old.Published || !p.catalog.live {
		return true, nil
	}

	type publicationFact struct {
		Relation  string                     `json:"relation"`
		Subject   string                     `json:"subject"`
		Condition string                     `json:"condition_name"`
		Params    map[string]json.RawMessage `json:"condition_params"`
	}
	facts, err := resourceDecodeRows[publicationFact](entries[key(resourceSourcePointerFacts)])
	if err != nil {
		return false, err
	}
	hasFact := slices.ContainsFunc(facts, func(f publicationFact) bool {
		return f.Relation == domain.PublicationRelation && f.Subject == domain.PublicationSubject && f.Condition == "" && f.Params != nil && len(f.Params) == 0
	})
	if !hasFact {
		return true, nil
	}

	receipts, err := resourceDecodeRows[struct {
		Kind          string                  `json:"kind"`
		Module        string                  `json:"module"`
		Catalog       string                  `json:"catalog_type"`
		Relation      string                  `json:"relation"`
		SubjectType   domain.SubjectType      `json:"subject_type"`
		SubjectID     domain.SubjectID        `json:"subject_id"`
		Active        bool                    `json:"active"`
		Invalidation  string                  `json:"invalidation"`
		Version       string                  `json:"source_version"`
		SchemaVersion int                     `json:"receipt_version"`
		Condition     string                  `json:"condition_name"`
		Params        string                  `json:"condition_parameters"`
		Scopes        []domain.ContainerScope `json:"scopes"`
	}](entries[key(resourceSourceObjectReceipts)])
	if err != nil {
		return false, err
	}
	for _, r := range receipts {
		if r.Kind == domain.PublicationReceipt && r.Module == p.module.catalogModule && r.Catalog == p.catalog.identity.Dotted &&
			r.Relation == domain.PublicationRelation && r.SubjectType == domain.SubjectTypeSystemClass && r.SubjectID == domain.ClassAnonymous &&
			r.Active && r.Invalidation == "" && r.Version == old.Version && r.SchemaVersion == 1 && r.Condition == "" && r.Params == "" &&
			slices.Equal(r.Scopes, p.oldScopes) {
			return false, nil
		}
	}
	return true, nil
}

func (s *resourceRegistrationStage) capturePublicationGrant(ctx context.Context, repo *Repository) (*resourcePublicationGrant, error) {
	p, src := s.registration, s.source
	if p.input.Action != kaname.ResourceDecisionPublish || p.parents.source != src || src.sealed ||
		p.module.catalogModule != p.catalog.identity.Module {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if !p.catalog.live || len(p.oldScopes) == 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	capture := &resourcePublicationGrant{stage: s}
	capture.old.ObjectType, capture.old.ObjectID = p.row.ObjectType, p.row.ObjectID
	var old struct {
		Labels       map[string]string `json:"labels"`
		AccessLabels map[string]string `json:"access_labels"`
	}
	images := src.entries[resourceSourceKey{kind: resourceSourceMirror, typ: p.row.ObjectType, id: p.row.ObjectID}]
	if len(images) != 1 || json.Unmarshal(images[0].value, &old) != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	capture.old.Labels, capture.old.AccessLabels = old.Labels, old.AccessLabels

	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(p.module.actor)}
	questions := newNativePolicyQuestions()
	seen := make(map[domain.ScopeAnchor]bool)
	for _, owner := range p.oldScopes {
		if !owner.Registered || owner.AccountID == "" {
			return nil, kaname.ErrSourceUnconfirmed
		}
		scope := domain.ScopeAnchor{Type: "account", ID: owner.AccountID}
		capture.old.ParentAccountIDs = append(capture.old.ParentAccountIDs, owner.AccountID)
		if owner.ProjectID != "" {
			if capture.old.ParentProjectID != "" && capture.old.ParentProjectID != owner.ProjectID {
				return nil, kaname.ErrSourceUnconfirmed
			}
			capture.old.ParentProjectID = owner.ProjectID
			scope = domain.ScopeAnchor{Type: "project", ID: owner.ProjectID}
		}
		if seen[scope] {
			continue
		}
		seen[scope] = true
		if err := questions.scopeAdmin(actor, scope); err != nil {
			return nil, err
		}
		if err := questions.createBinding(actor, scope); err != nil {
			return nil, err
		}
		capture.scopes = append(capture.scopes, scope)
	}
	policy, err := (&GrantPolicyWriters{repo: repo, bundle: src.lifetime.bundle}).WithCapturedProducerSources()
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	capture.plan, err = policy.discoverPolicyPlanWithRows(ctx, src.stageTX, policyWriteRequest{
		kind: kaname.AuthorityResource, actor: actor, global: true, nativeQuestions: questions, remainingReceiptBytes: &remaining,
	}, 0, src.budget)
	if err != nil {
		return nil, err
	}
	if capture.plan.producers == nil || capture.plan.population == nil || capture.plan.native == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	p.footprint.global = true
	s.footprint, err = p.footprint.classified()
	return capture, err
}

// Exhaust the same receipt population again under GLOBAL before choosing a
// clock. Comparing just the retained positive keys would miss new sources.
func (g *resourcePublicationGrant) recheck(ctx context.Context, w *authorityWriteTx) error {
	if g == nil || g.plan == nil || g.writer != nil || !g.stage.source.lifetime.beforeDecision(w) || w.fence.mode != kaname.AuthorityFenceGlobal {
		return kaname.ErrSourceUnconfirmed
	}
	index, remaining := 0, granteffect.MaxInputBytes
	err := visitActorReceiptPopulation(ctx, w.tx, g.plan.request.actor, g.plan.nativeBudget, &remaining, func(row producerReceiptWitness) error {
		if index >= len(g.plan.producers.receipts) || row != g.plan.producers.receipts[index] {
			return kaname.ErrAuthorityClassificationChanged
		}
		index++
		return nil
	})
	if err != nil {
		return err
	}
	if index != len(g.plan.producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	g.writer = w
	return nil
}

func (g *resourcePublicationGrant) require(ctx context.Context, w *authorityWriteTx) error {
	if g == nil || g.writer != w || !g.stage.source.lifetime.valid(w, g.plan.native.bundle) ||
		w.producerCaptures != nil || w.producerBudget != nil || w.policyGuards != nil {
		return kaname.ErrSourceUnconfirmed
	}
	bundle := g.plan.native.bundle
	if err := g.plan.producers.bind(w, bundle, g.plan.nativeBudget); err != nil {
		return err
	}
	w.policyGuards = maps.Clone(g.plan.guards)
	w.nativeRead = &protectedNativeRead{boundary: g.plan.native, global: true, budget: g.plan.nativeBudget}
	actor := g.plan.request.actor
	issuer := &plannedSemanticWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, bundle), actor: actor, nativeDeclared: true}
	for _, scope := range g.scopes {
		wanted := bundle.CompilePublication(g.stage.registration.catalog.identity.ObjectType, g.old, scope)
		if err := grantpolicy.RequirePublicationGrant(ctx, issuer, actor, scope, wanted); err != nil {
			if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
			}
			return err
		}
	}
	return ctx.Err()
}
