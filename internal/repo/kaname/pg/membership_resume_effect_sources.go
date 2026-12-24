// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzplan"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type membershipResumeFactScope struct {
	Active    bool
	AccountID domain.AccountID
}

func collectMembershipResumeFactScopes(rows pgx.Rows) ([]membershipResumeFactScope, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (membershipResumeFactScope, error) {
		var s membershipResumeFactScope
		var global bool
		err := row.Scan(&s.Active, &s.AccountID, &global)
		if err == nil && (global == (s.AccountID != "") || (s.AccountID != "" && !domain.IsAccountID(string(s.AccountID)))) {
			err = fmt.Errorf("%w: membership resume fact has no canonical scope", kaname.ErrSourceUnconfirmed)
		}
		return s, err
	})
}

func (r *membershipResumeEffectReview) readIndependentSources(ctx context.Context) error {
	w := r.writer
	var direct []kaname.CanonicalDirectSource
	accounts := make(map[domain.AccountID]bool)
	for cursor := ""; ; {
		limit := min(w.producerBudget.RemainingRows()-1, kaname.MaxCanonicalSourcePage)
		if limit < 1 {
			return kaname.ErrSourceReadLimit
		}
		rows, next, err := w.CanonicalDirectSources(ctx, kaname.CanonicalSourceFilter{Actor: r.target, After: cursor, Limit: limit})
		if err != nil {
			return err
		}
		if err := chargeNativePolicyBudget(w.producerBudget, len(rows)+1, 1); err != nil {
			return err
		}
		for _, row := range rows {
			accounts[row.AccountID] = true
		}
		direct = append(direct, rows...)
		if next == "" {
			break
		}
		if next == cursor {
			return kaname.ErrSourceUnconfirmed
		}
		cursor = next
	}
	gates, err := readMembershipResumeEffectGates(ctx, w, r.out.Pair, accounts)
	if err != nil {
		return err
	}
	for _, row := range direct {
		if !gates[row.AccountID].before {
			continue
		}
		set := w.bundle.CompileDirect(granteffect.Direct{
			SourceID: row.SourceID, ObjectType: row.ObjectType, ObjectID: row.ObjectID, Relation: row.Relation, Recipient: row.Recipient,
		})
		term := membershipResumeEffectSet{set: set, expiresAt: row.ExpiresAt, owner: row.AccountID, objectType: row.ObjectType, objectID: row.ObjectID}
		if err = r.addIndependent(term, r.hasStanding(row.ObjectType, row.ObjectID, row.Relation, row.Recipient) && set.Complete()); err != nil {
			return err
		}
	}
	return r.readIndependentClassSources(ctx)
}

func (r *membershipResumeEffectReview) readIndependentClassSources(ctx context.Context) error {
	w := r.writer
	classes, err := captureUserUnblockClasses(ctx, w, r.reader, r.out.DecisionAt, w.producerBudget)
	if err != nil {
		return err
	}
	anchors := make([]serviceAccountMaterializedSource, 0, len(classes.bindings))
	for _, row := range classes.bindings {
		anchors = append(anchors, serviceAccountMaterializedSource{objectType: string(row.Binding.ResourceType), objectID: row.Binding.ResourceID})
	}
	scopes, err := readMembershipResumeFactScopes(ctx, w, anchors)
	if err != nil {
		return err
	}
	for i, row := range classes.bindings {
		b := row.Binding
		if b.Status != domain.AccessBindingStatusActive || !scopes[i].Active ||
			(b.ExpiresAt != nil && !b.ExpiresAt.After(r.out.DecisionAt)) {
			continue
		}
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		set, err := sharedClassBindingEffect(w.bundle, row, scope, r.work)
		if err != nil {
			return err
		}
		check, checked := classes.roles[b.RoleID]
		verified := row.Role != nil && checked && check.err == nil && membershipResumeNativeEffect(w.bundle, set)
		err = requireSharedClassReads(w.bundle, set, r.work)
		if err != nil && !errors.Is(err, kaname.ErrSourceUnconfirmed) {
			return err
		}
		if err := r.addIndependent(membershipResumeEffectSet{set: set, expiresAt: b.ExpiresAt, scope: scope, owner: scopes[i].AccountID}, verified && err == nil); err != nil {
			return err
		}
	}
	return r.readIndependentClassFacts(ctx, classes.leaves)
}

func (r *membershipResumeEffectReview) readIndependentClassFacts(ctx context.Context, leaves []restoreStandingFact) error {
	w := r.writer
	for _, row := range leaves {
		class := domain.Subject{Type: domain.SubjectTypeSystemClass, ID: domain.SubjectID(strings.TrimPrefix(row.subject, "system_class:"))}
		if !slices.Contains(domain.SpeakerClasses(subjectPolicyKey(r.target)), row.subject) || class.Validate() != nil {
			return kaname.ErrSourceUnconfirmed
		}
		set := w.bundle.CompileDirect(granteffect.Direct{
			SourceID:   row.objectType + ":" + row.objectID + ":" + row.relation,
			ObjectType: row.objectType, ObjectID: row.objectID, Relation: row.relation, Recipient: class,
		})
		// The census also contains ledger-only and publication rows.
		// A publication counts as OLD coverage only with both the current
		// accepted receipt and a live serving fact on the same snapshot.
		verified := false
		if set.Complete() && row.subject == domain.PublicationSubject && row.relation == domain.PublicationRelation {
			var servingFact bool
			if err := chargeNativePolicyBudget(w.producerBudget, 1, 1); err != nil {
				return err
			}
			err := w.tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.relation_fact
 WHERE object_type=$1 AND object_id=$2 AND relation=$3 AND subject=$4 AND condition_name='' AND condition_params='{}'::jsonb)`,
				row.objectType, row.objectID, row.relation, row.subject).Scan(&servingFact)
			if err != nil {
				return err
			}
			if servingFact {
				native := nativeAdministrativeSources{w: w.authorityWriteTx, bundle: w.bundle}
				fact := relverdict.AdministrativeFact{
					ObjectType: row.objectType, ObjectID: row.objectID, Relation: row.relation, Subject: row.subject,
					QuestionSubject: subjectPolicyKey(r.target), QuestionObjectType: row.objectType, QuestionObjectID: row.objectID, QuestionRelation: row.relation,
				}
				verified, _, err = native.producerFact(ctx, fact, w.producerBudget)
				switch {
				case errors.Is(err, relverdict.ErrAdministrativeSourceLimit):
					return kaname.ErrSourceReadLimit
				case errors.Is(err, relverdict.ErrAdministrativeSourceUnconfirmed):
					verified = false
				case err != nil:
					return err
				}
			}
		}
		if err := r.addIndependent(membershipResumeEffectSet{set: set, objectType: row.objectType, objectID: row.objectID}, verified); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (r *membershipResumeEffectReview) addIndependent(term membershipResumeEffectSet, verified bool) error {
	if err := r.chargeEffect(term.set); err != nil {
		return err
	}
	if verified {
		r.independent = append(r.independent, term)
	} else {
		r.uncertain = append(r.uncertain, term)
	}
	return nil
}

func (r *membershipResumeEffectReview) chargeEffect(set granteffect.Set) error {
	n, bytes, steps := set.Cost()
	if bytes > granteffect.MaxInputBytes-r.effectBytes || !r.work.Charge(1+n+steps) {
		return kaname.ErrSourceReadLimit
	}
	r.effectBytes += bytes
	return nil
}

func (r *membershipResumeEffectReview) checkReturningPaths(ctx context.Context) error {
	var bindings []grantsource.BindingSource
	var materialized serviceAccountRestoreMaterialized
	for _, path := range r.paths {
		if path.binding != nil {
			bindings = append(bindings, path.binding.Source.BindingSource)
		}
		if path.physical != nil {
			materialized.facts = append(materialized.facts, *path.physical)
		}
	}
	w := r.writer
	if err := materialized.validate(ctx, w.authorityWriteTx, w.bundle, w.producerBudget); err != nil {
		return fmt.Errorf("membership resume materialized effects: %w", err)
	}
	projections, err := captureRestoreProjections(ctx, w, bindings, r.out.DecisionAt)
	if err != nil {
		return err
	}
	r.projections = projections
	type proposedPath struct {
		path membershipResumeEffectPath
		term membershipResumeEffectSet
	}
	var candidates []proposedPath
	for _, path := range r.paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		term, confirmed, err := r.compilePath(path)
		if err != nil {
			return err
		}
		if !path.returns {
			if err := r.addIndependent(term, confirmed && r.hasServingPath(path, term)); err != nil {
				return err
			}
			continue
		}
		if !confirmed || !term.set.Complete() || term.set.Identity() != w.bundle.Identity() {
			return fmt.Errorf("%w: membership resume returning source compilation", kaname.ErrSourceUnconfirmed)
		}
		if err := r.chargeEffect(term.set); err != nil {
			return err
		}
		n, _, _ := term.set.Cost()
		if n > 0 {
			candidates = append(candidates, proposedPath{path, term})
		}
	}
	for _, c := range candidates {
		returns, err := returningMembershipEffect(r.work, c.term, r.independent, r.uncertain)
		switch {
		case err == errMembershipPartialCoverage:
			// All overlapping sources are confirmed. We cannot subtract a
			// partial grant or a shorter lifetime exactly. Require authority
			// for the entire compiled candidate, including the overlap.
		case err != nil:
			return err
		case !returns:
			continue
		}
		switch {
		case c.path.binding != nil:
			r.out.Bindings = append(r.out.Bindings, *c.path.binding)
		case c.path.direct != nil:
			r.out.Direct = append(r.out.Direct, *c.path.direct)
		case c.path.folded != nil:
			fold := c.path.folded
			if fold.Carrier.Anchor.Type == "cluster" && fold.EffectOwner != "" {
				role := fold.Carrier.Role
				projection, found := projections[fold.Carrier.Binding.RoleID]
				if role == nil || role.ResourceVersion == "" || !found || projection.err != nil {
					return fmt.Errorf("%w: membership resume cluster tuple has no current role projection", kaname.ErrSourceUnconfirmed)
				}
				fold.Projection = projection.checkpoint
			}
			r.out.Folded = append(r.out.Folded, *fold)
		}
	}
	return ctx.Err()
}

func (r *membershipResumeEffectReview) compilePath(path membershipResumeEffectPath) (membershipResumeEffectSet, bool, error) {
	bundle := r.writer.bundle
	term := membershipResumeEffectSet{owner: path.account, expiresAt: path.expiresAt}
	direct := path.direct
	if path.folded != nil {
		direct = &path.folded.MembershipResumeDirectGrant
	}
	if direct != nil {
		term.scope = direct.Scope
		term.objectType, term.objectID = direct.Source.ObjectType, direct.Source.ObjectID
		term.set = bundle.CompileDirect(direct.Source)
		return term, term.set.Complete(), nil
	}
	row := path.binding
	src := row.Source
	b := src.Binding
	term.scope = src.Anchor
	if src.Role == nil {
		if b.RoleID != "" || !b.System || b.GrantedRelation == "" || len(b.Target.Resources) != 0 {
			return term, false, nil
		}
		term.objectType, term.objectID = term.scope.Type, term.scope.ID
		term.set = bundle.CompileDirect(granteffect.Direct{
			SourceID: string(b.ID), ObjectType: term.scope.Type, ObjectID: term.scope.ID, Relation: b.GrantedRelation, Recipient: r.target,
		})
		return term, term.set.Complete(), nil
	}
	if b.RoleID != src.Role.ID || src.Role.ResourceVersion == "" || (src.CapabilityVersion != 0 && src.CapabilityVersion != 1) {
		return term, false, nil
	}
	if !r.work.Charge(1 + len(src.Role.Rules)) {
		return term, false, kaname.ErrSourceReadLimit
	}
	term.set = bundle.Compile(granteffect.Binding{
		SourceID: string(b.ID), Role: *src.Role, Scope: term.scope, Target: b.Target,
		Recipient: r.target, Subjects: []domain.Subject{r.target}, CapabilityVersion: src.CapabilityVersion,
	})
	projection, checked := r.projections[b.RoleID]
	if checked && projection.err == nil && term.set.Complete() {
		row.Projection = projection.checkpoint
		return term, true, nil
	}
	return term, false, nil
}

func (r *membershipResumeEffectReview) hasStanding(objectType, objectID, relation string, recipient domain.Subject) bool {
	return r.standing[restoreStandingFact{objectType, objectID, relation, domain.FGASubjectRef(string(recipient.Type), string(recipient.ID))}]
}

func (r *membershipResumeEffectReview) hasServingPath(path membershipResumeEffectPath, term membershipResumeEffectSet) bool {
	switch {
	case path.physical != nil:
		return true // validated against the current producer before compiling
	case path.direct != nil:
		d := path.direct.Source
		return r.hasStanding(d.ObjectType, d.ObjectID, d.Relation, d.Recipient)
	case path.binding != nil:
		return membershipResumeNativeEffect(r.writer.bundle, term.set)
	}
	return false
}

// A projected native rule contributes only if the serving plan has the
// corresponding binding arm. The compiler also describes possible emitted
// facts. Those facts support OLD only after their current producer is checked.
func membershipResumeNativeEffect(bundle *granteffect.Bundle, set granteffect.Set) bool {
	return !slices.ContainsFunc(set.Effects(), func(effect granteffect.Effect) bool {
		switch effect.Provenance.Primitive {
		case "explicit_meta":
			return false
		case "object_rule":
			if effect.Kind != granteffect.Use || effect.Action.Kind != grantcoverage.Verb {
				return true
			}
			plan, err := bundle.Plan(effect.Type, "v_"+effect.Action.Name)
			if err != nil {
				return true
			}
			origin, _, _ := strings.Cut(effect.Provenance.ModelOrigin, " → ")
			return !slices.ContainsFunc(plan.Atoms, func(atom authzplan.Atom) bool {
				return atom.Kind == authzplan.AtomBinding && atom.ParentType == "" && atom.Origin == origin
			})
		default:
			return true
		}
	})
}

// Profile tuples target a global user but the serving read tests every
// carrier's membership scope. An ordinary tenant fact tests the actual
// target owner, including a tenant tuple produced by a cluster binding.
func membershipResumeFoldedAccount(objectType string, objectAccount, anchorAccount domain.AccountID) domain.AccountID {
	if objectType == "iam_user" {
		return anchorAccount
	}
	return objectAccount
}
