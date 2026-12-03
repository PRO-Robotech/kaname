// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"reflect"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// This is the role-carrier part of the proposed Grant effect. It retains the
// authored and materializing forms until RC has confirmed the projections and
// the final clock has selected the live carriers.
type initialRegistrationBindingGrant struct {
	binding             granteffect.Binding
	authored            granteffect.Set
	materialized        granteffect.Set
	authoredBefore      granteffect.Set
	materializedBefore  granteffect.Set
	expiresAt           *time.Time
	pending             bool
	projectionPending   bool
	differentProjection bool
}

type initialRegistrationGrantEffects struct {
	accountOwner          granteffect.Set
	bindings              []initialRegistrationBindingGrant
	clusterAdmins         []initialRegistrationClusterAdmin
	unmatchedClusterFacts map[domain.Subject]bool
	scopeRelations        []initialRegistrationRelationGrant
}

func (c *initialRegistrationCapture) compileGrantEffects(ctx context.Context, work *granteffect.ProofBudget) (initialRegistrationGrantEffects, error) {
	if err := ctx.Err(); err != nil {
		return initialRegistrationGrantEffects{}, err
	}
	if c == nil || c.initialRegistrationBindingCensus == nil || c.source == nil || c.source.sealed ||
		c.source.lifetime == nil || c.source.lifetime.ended || c.source.lifetime.prepared != nil ||
		c.source.lifetime.bundle == nil || work == nil {
		return initialRegistrationGrantEffects{}, kaname.ErrSourceUnconfirmed
	}
	bundle := c.source.lifetime.bundle
	if err := bundle.Validate(); err != nil {
		return initialRegistrationGrantEffects{}, err
	}
	return c.compileInitialObjectGrants(ctx, work,
		func(d granteffect.Direct) granteffect.MetadataDelta {
			return bundle.CompileInitialRegistrationDirect(d, c.image)
		},
		func(b granteffect.Binding) granteffect.MetadataDelta {
			return bundle.CompileInitialRegistrationBinding(b, c.image)
		})
}

func (c *initialRegistrationCapture) compileInitialObjectGrants(ctx context.Context, work *granteffect.ProofBudget, direct func(granteffect.Direct) granteffect.MetadataDelta, bindingEffect func(granteffect.Binding) granteffect.MetadataDelta) (initialRegistrationGrantEffects, error) {
	return c.compileHeldObjectGrants(ctx, work, direct, bindingEffect, true)
}

func (c *initialRegistrationCapture) compileHeldObjectGrants(ctx context.Context, work *granteffect.ProofBudget, direct func(granteffect.Direct) granteffect.MetadataDelta, bindingEffect func(granteffect.Binding) granteffect.MetadataDelta, requireAbsentOld bool) (initialRegistrationGrantEffects, error) {
	bundle := c.source.lifetime.bundle
	var grants initialRegistrationGrantEffects
	totalEffects, totalBytes := 0, 0
	check := func(delta granteffect.MetadataDelta) error {
		bc, bb, bs := delta.Before.Cost()
		ac, ab, as := delta.After.Cost()
		totalEffects += bc + ac
		totalBytes += bb + ab
		if totalEffects > granteffect.MaxEffects || totalBytes > granteffect.MaxInputBytes || !work.Charge(1+bs+as) {
			return kaname.ErrSourceReadLimit
		}
		if (requireAbsentOld && bc != 0) || !delta.Before.Complete() || !delta.After.Complete() ||
			delta.Before.Identity() != bundle.Identity() || delta.After.Identity() != bundle.Identity() {
			return kaname.ErrSourceUnconfirmed
		}
		return nil
	}
	compileDirect := func(source granteffect.Direct) (granteffect.Set, error) {
		delta := direct(source)
		return delta.After, check(delta)
	}

	var err error
	if c.accountOwner != (granteffect.Direct{}) {
		grants.accountOwner, err = compileDirect(c.accountOwner)
		if err != nil {
			return initialRegistrationGrantEffects{}, err
		}
	}
	grants.clusterAdmins, grants.unmatchedClusterFacts, err = c.clusterAdminSources(ctx, work)
	if err != nil {
		return initialRegistrationGrantEffects{}, err
	}
	for i := range grants.clusterAdmins {
		if err := ctx.Err(); err != nil {
			return initialRegistrationGrantEffects{}, err
		}
		grant := &grants.clusterAdmins[i]
		grant.effects, err = compileDirect(grant.source)
		if err != nil {
			return initialRegistrationGrantEffects{}, err
		}
	}
	grants.scopeRelations, err = c.relationGrantCandidates(ctx, work)
	if err != nil {
		return initialRegistrationGrantEffects{}, err
	}
	directCount := 1 + len(grants.clusterAdmins) + len(grants.unmatchedClusterFacts) + len(grants.scopeRelations)
	if directCount > granteffect.MaxEffects {
		return initialRegistrationGrantEffects{}, kaname.ErrSourceReadLimit
	}
	for i := range grants.scopeRelations {
		if err := ctx.Err(); err != nil {
			return initialRegistrationGrantEffects{}, err
		}
		candidate := &grants.scopeRelations[i]
		candidate.effects, err = compileDirect(candidate.source)
		if err != nil {
			return initialRegistrationGrantEffects{}, err
		}
	}
	for _, carrier := range c.bindings {
		recipients, err := domain.NormalizeSubjects(carrier.binding.Subjects, "", "")
		if err != nil {
			return initialRegistrationGrantEffects{}, kaname.ErrSourceUnconfirmed
		}
		sameRules := reflect.DeepEqual(carrier.binding.Role.Rules, carrier.authoredRules)
		binding := carrier.binding
		for _, recipient := range recipients {
			if err := ctx.Err(); err != nil {
				return initialRegistrationGrantEffects{}, err
			}
			if directCount+len(grants.bindings) >= granteffect.MaxEffects {
				return initialRegistrationGrantEffects{}, kaname.ErrSourceReadLimit
			}
			binding.Recipient = recipient
			materialized := bindingEffect(binding)
			if err := check(materialized); err != nil {
				return initialRegistrationGrantEffects{}, err
			}
			authored, source := materialized, binding
			if !sameRules {
				source.Role.Rules = carrier.authoredRules
				authored = bindingEffect(source)
				if err := check(authored); err != nil {
					return initialRegistrationGrantEffects{}, err
				}
			}
			grants.bindings = append(grants.bindings, initialRegistrationBindingGrant{
				binding: source, authored: authored.After, materialized: materialized.After,
				authoredBefore: authored.Before, materializedBefore: materialized.Before,
				expiresAt: carrier.expiresAt, pending: carrier.pending, projectionPending: carrier.projectionPending,
				differentProjection: !sameRules,
			})
		}
	}
	return grants, nil
}
