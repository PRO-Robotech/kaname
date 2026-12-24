// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

func (w *membershipResumeIssuer) AdmitSourceActor(ctx context.Context, actor domain.Subject) (kaname.SourceReadCost, error) {
	if !w.holdsDecision() || w.actor != actor {
		return kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return w.plannedSemanticWriteTx.AdmitSourceActor(ctx, actor)
}

func (w *membershipResumeIssuer) RoleProjectionCheckpoint(ctx context.Context, id domain.RoleID) (granteffect.ProjectionCheckpoint, kaname.SourceReadCost, error) {
	if !w.holdsDecision() {
		return granteffect.ProjectionCheckpoint{}, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return w.plannedSemanticWriteTx.RoleProjectionCheckpoint(ctx, id)
}

func (w *membershipResumeIssuer) BindingCapabilityVersions(ctx context.Context, ids []domain.AccessBindingID) (map[domain.AccessBindingID]int, error) {
	if !w.holdsDecision() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return w.plannedSemanticWriteTx.BindingCapabilityVersions(ctx, ids)
}

func (w *membershipResumeIssuer) CanonicalDirectSources(ctx context.Context, f kaname.CanonicalSourceFilter) ([]kaname.CanonicalDirectSource, string, error) {
	if !w.holdsDecision() || w.actor != f.Actor {
		return nil, "", kaname.ErrSourceUnconfirmed
	}
	sources, next, err := w.plannedSemanticWriteTx.CanonicalDirectSources(ctx, f)
	if err != nil {
		return nil, "", err
	}
	scopes := make([]domain.ScopeAnchor, 0, len(sources))
	for _, s := range sources {
		if s.AccountID != "" {
			scopes = append(scopes, membershipResumeIssuerAccount(s.AccountID))
		}
	}
	if err := w.loadPaths(ctx, scopes); err != nil {
		return nil, "", err
	}
	before := len(sources)
	sources = slices.DeleteFunc(sources, func(s kaname.CanonicalDirectSource) bool {
		if s.AccountID == "" {
			return false
		}
		path := w.paths[membershipResumeIssuerAccount(s.AccountID)]
		return !path.active || !path.membershipAllowed
	})
	return sources, next, w.chargeDiscarded(before-len(sources), next)
}

func (w *membershipResumeIssuer) CanonicalCreatorSources(ctx context.Context, f kaname.CanonicalSourceFilter) ([]kaname.CanonicalCreatorSource, string, error) {
	if !w.holdsDecision() || w.actor != f.Actor {
		return nil, "", kaname.ErrSourceUnconfirmed
	}
	sources, next, err := w.plannedSemanticWriteTx.CanonicalCreatorSources(ctx, f)
	if err != nil {
		return nil, "", err
	}
	scopes := make([]domain.ScopeAnchor, 0, len(sources))
	for _, s := range sources {
		scopes = append(scopes, membershipResumeIssuerAccount(s.AccountID))
	}
	if err := w.loadPaths(ctx, scopes); err != nil {
		return nil, "", err
	}
	before := len(sources)
	sources = slices.DeleteFunc(sources, func(s kaname.CanonicalCreatorSource) bool {
		path := w.paths[membershipResumeIssuerAccount(s.AccountID)]
		return !path.active || !path.membershipAllowed
	})
	return sources, next, w.chargeDiscarded(before-len(sources), next)
}

func (w *membershipResumeIssuer) ProducerSources(ctx context.Context, f kaname.CanonicalSourceFilter) (kaname.ProducerSourcePage, string, error) {
	if !w.holdsDecision() || w.actor != f.Actor {
		return kaname.ProducerSourcePage{}, "", kaname.ErrSourceUnconfirmed
	}
	page, next, err := w.plannedSemanticWriteTx.ProducerSources(ctx, f)
	if err != nil {
		return kaname.ProducerSourcePage{}, "", err
	}
	scopes := make([]domain.ScopeAnchor, 0, len(page.Sources))
	for _, source := range page.Sources {
		if source.Issue != "" {
			continue
		}
		for _, scope := range source.Receipt.Scopes {
			scopes = append(scopes, membershipResumeIssuerAccount(domain.AccountID(scope.AccountID)))
		}
	}
	if err := w.loadPaths(ctx, scopes); err != nil {
		return kaname.ProducerSourcePage{}, "", err
	}
	page.Sources = slices.DeleteFunc(page.Sources, func(source kaname.ProducerSource) bool {
		// Preserve the base reader's classification of unconfirmed sources.
		// Their recorded scopes may differ from current authoritative ownership.
		if source.Issue != "" {
			return false
		}
		public := source.Receipt.Subject.Type == domain.SubjectTypeSystemClass
		for _, scope := range source.Receipt.Scopes {
			path := w.paths[membershipResumeIssuerAccount(domain.AccountID(scope.AccountID))]
			if !path.active || (!public && !path.membershipAllowed) {
				return true
			}
		}
		return false
	})
	// The original producer cost already accounts for all physical rows.
	return page, next, nil
}

// Keep the physical cursor so that an empty page of effective sources can
// still advance. The shared budget pays for hidden rows and the lookahead.
func (w *membershipResumeIssuer) chargeDiscarded(n int, next string) error {
	if next != "" {
		n++
	}
	return w.ChargeSourceRead(kaname.SourceReadCost{Rows: n})
}

func (w *membershipResumeIssuer) Groups() group.ReaderIface {
	return membershipResumeIssuerGroups{ReaderIface: w.plannedSemanticWriteTx.Groups(), issuer: w}
}

type membershipResumeIssuerGroups struct {
	group.ReaderIface
	issuer *membershipResumeIssuer
}

func (r membershipResumeIssuerGroups) List(ctx context.Context, f group.ListFilter) ([]domain.Group, string, error) {
	w := r.issuer
	if !w.holdsDecision() || f.Member == nil || *f.Member != w.actor {
		return nil, "", kaname.ErrSourceUnconfirmed
	}
	groups, next, err := r.ReaderIface.List(ctx, f)
	if err != nil {
		return nil, "", err
	}
	scopes := make([]domain.ScopeAnchor, 0, len(groups))
	for _, g := range groups {
		scopes = append(scopes, membershipResumeIssuerAccount(g.AccountID))
	}
	if err := w.loadPaths(ctx, scopes); err != nil {
		return nil, "", err
	}
	before := len(groups)
	groups = slices.DeleteFunc(groups, func(g domain.Group) bool {
		path := w.paths[membershipResumeIssuerAccount(g.AccountID)]
		return !path.active || !path.membershipAllowed
	})
	if err := w.chargeDiscarded(before-len(groups), next); err != nil {
		return nil, "", err
	}
	for _, g := range groups {
		w.groups[g.ID] = true
	}
	return groups, next, nil
}

func (w *membershipResumeIssuer) AccessBindings() access_binding.ReaderIface {
	return membershipResumeIssuerBindings{ReaderIface: w.plannedSemanticWriteTx.AccessBindings(), issuer: w}
}

type membershipResumeIssuerBindings struct {
	access_binding.ReaderIface
	issuer *membershipResumeIssuer
}

func (r membershipResumeIssuerBindings) ListBySubject(ctx context.Context, typ domain.SubjectType, id domain.SubjectID, f access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
	w := r.issuer
	if !w.holdsDecision() || ((typ != w.actor.Type || id != w.actor.ID) &&
		(typ != domain.SubjectTypeGroup || !w.groups[domain.GroupID(id)])) {
		return nil, "", kaname.ErrSourceUnconfirmed
	}
	bindings, next, err := r.ReaderIface.ListBySubject(ctx, typ, id, f)
	if err != nil {
		return nil, "", err
	}
	scopes := make([]domain.ScopeAnchor, 0, len(bindings))
	for _, b := range bindings {
		scopes = append(scopes, membershipResumeIssuerBindingScope(b))
	}
	if err := w.loadPaths(ctx, scopes); err != nil {
		return nil, "", err
	}
	before := len(bindings)
	bindings = slices.DeleteFunc(bindings, func(b domain.AccessBinding) bool {
		scope := membershipResumeIssuerBindingScope(b)
		path := w.paths[scope]
		return !path.active || (scope.Type != "cluster" && !path.membershipAllowed)
	})
	return bindings, next, w.chargeDiscarded(before-len(bindings), next)
}

func membershipResumeIssuerBindingScope(b domain.AccessBinding) domain.ScopeAnchor {
	return domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
}

func (w *membershipResumeIssuer) Accounts() account.ReaderIface {
	return membershipResumeIssuerAccounts{ReaderIface: w.plannedSemanticWriteTx.Accounts(), issuer: w}
}

type membershipResumeIssuerAccounts struct {
	account.ReaderIface
	issuer *membershipResumeIssuer
}

func (r membershipResumeIssuerAccounts) Get(ctx context.Context, id domain.AccountID) (domain.Account, error) {
	path, err := r.issuer.scopePath(ctx, membershipResumeIssuerAccount(id))
	if err != nil {
		return domain.Account{}, err
	}
	if !path.active {
		return domain.Account{}, iamerr.ErrNotFound
	}
	return r.ReaderIface.Get(ctx, id)
}

func (w *membershipResumeIssuer) Projects() project.ReaderIface {
	return membershipResumeIssuerProjects{ReaderIface: w.plannedSemanticWriteTx.Projects(), issuer: w}
}

type membershipResumeIssuerProjects struct {
	project.ReaderIface
	issuer *membershipResumeIssuer
}

func (r membershipResumeIssuerProjects) Get(ctx context.Context, id domain.ProjectID) (domain.Project, error) {
	path, err := r.issuer.scopePath(ctx, domain.ScopeAnchor{Type: "project", ID: string(id)})
	if err != nil {
		return domain.Project{}, err
	}
	if !path.active {
		return domain.Project{}, iamerr.ErrNotFound
	}
	return r.ReaderIface.Get(ctx, id)
}
