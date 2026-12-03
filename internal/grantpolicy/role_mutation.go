// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RoleMutationCarrier is one held ACTIVE or PENDING source. The writer
// supplies every carrier of the changed role and each carrier selecting or
// covering its object. InObjectScope is the witnessed containment of the
// focal object, including the owning account of a project-scoped role.
type RoleMutationCarrier struct {
	Binding       granteffect.Binding
	Pending       bool
	ExpiresAt     *time.Time
	InObjectScope bool
}

// RequireRoleMutationGrants compares grants from role rules and selectors on
// the role object in one OLD/NEW image. Method, reference, full-content and
// structural creation checks remain independent gates in the writer.
func RequireRoleMutationGrants(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject,
	old *domain.Role, next domain.Role, writeRules bool, carriers []RoleMutationCarrier) error {
	if w == nil {
		return unavailable()
	}
	if len(carriers) > granteffect.MaxEffects {
		return kaname.ErrSourceReadLimit
	}
	if !writeRules && (old == nil || !reflect.DeepEqual(old.Rules, next.Rules) || !slices.Equal(old.Permissions, next.Permissions)) {
		return unavailable()
	}
	image, err := w.SemanticBundle().PrepareRoleSelectorMutation(old, next)
	if err != nil {
		return unavailable()
	}
	return requireRoleGrantEffects(ctx, w, actor, next.ID, true, func(add func(SelectorMoveEffect) error) error {
		bundle := w.SemanticBundle()
		at := w.AuthorityFence().DecisionAt()
		focal := domain.ResourceRef{Type: "iam.role", ID: string(next.ID)}
		seen := make(map[string]bool, len(carriers))
		hasOwnCarrier := false
		for _, c := range carriers {
			if err := ctx.Err(); err != nil {
				return err
			}
			b := c.Binding
			if b.SourceID == "" || seen[b.SourceID] {
				return unavailable()
			}
			seen[b.SourceID] = true
			if c.ExpiresAt != nil && !c.ExpiresAt.After(at) {
				continue
			}
			own := b.Role.ID == next.ID
			if own && old == nil {
				return unavailable()
			}
			if own {
				hasOwnCarrier = true
				// Both populations refer to this same held OLD role.
				b.Role = *old
			}
			focalChanges := own && writeRules || image.LabelsMayChange(b.Role)
			subjects, err := domain.NormalizeSubjects(b.Subjects, "", "")
			if err != nil || len(subjects) == 0 {
				return unavailable()
			}
			b.Subjects = subjects
			for _, recipient := range subjects {
				if err := ctx.Err(); err != nil {
					return err
				}
				b.Recipient = recipient
				after := b
				if own && writeRules {
					after.Role = next
					// Mirrors PromoteRoleCapabilities on live all-in-scope carriers.
					if len(b.Target.Resources) == 0 {
						after.CapabilityVersion = 1
					}
				}
				carrier := MetadataBinding{Binding: after, Pending: c.Pending, ExpiresAt: c.ExpiresAt}
				if old != nil {
					delta := granteffect.MetadataDelta{Before: bundle.Compile(b)}
					carrier.Changes = own && writeRules
					if carrier.Changes {
						delta.After = bundle.Compile(after)
					}
					if err := add(SelectorMoveEffect{Carrier: carrier, Delta: delta}); err != nil {
						return err
					}
				}
				if c.InObjectScope {
					carrier.Changes = focalChanges
					delta := image.Binding(b, after.Role, after.CapabilityVersion)
					if err := add(SelectorMoveEffect{Carrier: carrier, Delta: delta, Focal: focal}); err != nil {
						return err
					}
				}
			}
		}
		if writeRules && !hasOwnCarrier {
			fallback := granteffect.Binding{SourceID: "proposed-role:" + string(next.ID), Role: next,
				Scope: roleScope(next), Target: domain.AccessTarget{AllInScope: true},
				Recipient: actor, Subjects: []domain.Subject{actor}, CapabilityVersion: 1}
			return add(SelectorMoveEffect{Carrier: MetadataBinding{Binding: fallback, Changes: true},
				Delta: granteffect.MetadataDelta{After: bundle.Compile(fallback)}, UnboundRole: true})
		}
		return ctx.Err()
	})
}
