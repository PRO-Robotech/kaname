// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// NativeCreationSource is one held direct fact or one authored binding with all
// of its recipients. ProjectedRules records an independent projection when it
// differs from the authored role. Both active and pending carriers belong here.
type NativeCreationSource struct {
	Direct         *granteffect.Direct
	Binding        *granteffect.Binding
	ProjectedRules *domain.Rules
	ExpiresAt      *time.Time
}

// RequireGroupCreationGrant evaluates the complete supplied population at the
// writer's decision point. The writer must first establish group absence and
// confirm source completeness, versions, parent pointers and pending effects.
func RequireGroupCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, group domain.Group,
	account domain.Account, accountCluster domain.ClusterID, sources []NativeCreationSource, work *granteffect.ProofBudget) error {
	return requireNativeCreationGrant(ctx, w, actor, domain.ScopeAnchor{Type: "account", ID: string(account.ID)}, sources, work, func(bundle *granteffect.Bundle) (nativeCreationEffects, error) {
		return bundle.PrepareGroupCreation(group, account, accountCluster)
	})
}

// RequireServiceAccountCreationGrant evaluates the positive effects of the
// exact new account image against the issuer's held OLD sources.
func RequireServiceAccountCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, target domain.ServiceAccount,
	account domain.Account, accountCluster domain.ClusterID, sources []NativeCreationSource, work *granteffect.ProofBudget) error {
	return requireNativeCreationGrant(ctx, w, actor, domain.ScopeAnchor{Type: "account", ID: string(account.ID)}, sources, work, func(bundle *granteffect.Bundle) (nativeCreationEffects, error) {
		return bundle.PrepareServiceAccountCreation(target, account, accountCluster)
	})
}

// RequireAccountRoleCreationGrant checks the rights introduced by the new
// native role and its account pointer. Project-scoped roles have no such edge.
func RequireAccountRoleCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, role domain.Role,
	account domain.Account, cluster domain.ClusterID, sources []NativeCreationSource, work *granteffect.ProofBudget) error {
	return requireNativeCreationGrant(ctx, w, actor, domain.ScopeAnchor{Type: "account", ID: string(account.ID)}, sources, work, func(bundle *granteffect.Bundle) (nativeCreationEffects, error) {
		return bundle.PrepareAccountRoleCreation(role, account, cluster)
	})
}

type nativeCreationEffects interface {
	Binding(granteffect.Binding) granteffect.MetadataDelta
	Direct(granteffect.Direct) granteffect.MetadataDelta
}

func requireNativeCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject,
	scope domain.ScopeAnchor, sources []NativeCreationSource, work *granteffect.ProofBudget,
	prepare func(*granteffect.Bundle) (nativeCreationEffects, error),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) || actor.Validate() != nil || actor.ID == "*" ||
		len(sources) == 0 || work == nil {
		return unavailable()
	}
	if domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil {
		return unavailable()
	}
	if len(sources) > granteffect.MaxEffects || !work.Charge(len(sources)) {
		return kaname.ErrSourceReadLimit
	}
	image, err := prepare(w.SemanticBundle())
	if err != nil {
		return unavailable()
	}
	totalEffects, totalBytes := 0, 0
	accept := func(delta granteffect.MetadataDelta) (granteffect.Set, error) {
		before, _, _ := delta.Before.Cost()
		if !delta.Before.Complete() || before != 0 || !delta.After.Complete() {
			return granteffect.Set{}, kaname.ErrSourceUnconfirmed
		}
		count, size, steps := delta.After.Cost()
		totalEffects += count
		totalBytes += size
		if totalEffects > granteffect.MaxEffects || totalBytes > granteffect.MaxInputBytes || !work.Charge(1+steps) {
			return granteffect.Set{}, kaname.ErrSourceReadLimit
		}
		return delta.After, nil
	}
	var changes []InitialRegistrationGrant
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		if (source.Direct == nil) == (source.Binding == nil) || (source.Direct != nil && source.ProjectedRules != nil) {
			return kaname.ErrSourceUnconfirmed
		}
		if source.Direct != nil {
			if len(changes) >= granteffect.MaxEffects {
				return kaname.ErrSourceReadLimit
			}
			effect, err := accept(image.Direct(*source.Direct))
			if err != nil {
				return err
			}
			changes = append(changes, InitialRegistrationGrant{Recipient: source.Direct.Recipient, Authored: effect, ExpiresAt: source.ExpiresAt})
			continue
		}
		recipients, err := domain.NormalizeSubjects(source.Binding.Subjects, "", "")
		if err != nil {
			return kaname.ErrSourceUnconfirmed
		}
		if len(recipients) > granteffect.MaxEffects-len(changes) || !work.Charge(len(recipients)) {
			return kaname.ErrSourceReadLimit
		}
		for _, recipient := range recipients {
			if err := ctx.Err(); err != nil {
				return err
			}
			binding := *source.Binding
			binding.Recipient = recipient
			authored, err := accept(image.Binding(binding))
			if err != nil {
				return err
			}
			change := InitialRegistrationGrant{Recipient: recipient, Binding: &binding, Authored: authored, ExpiresAt: source.ExpiresAt}
			if source.ProjectedRules != nil {
				projected := binding
				projected.Role.Rules = *source.ProjectedRules
				effect, err := accept(image.Binding(projected))
				if err != nil {
					return err
				}
				change.Materialized = &effect
			}
			changes = append(changes, change)
		}
	}
	return requireInitialObjectGrant(ctx, w, actor, scope, work, changes)
}
