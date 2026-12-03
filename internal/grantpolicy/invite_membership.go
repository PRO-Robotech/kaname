// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// InviteMembershipSource is one source observed before insertion. The writer
// holds both authored and materialized rules when they differ. Only confirmed
// active, stable projections may cover the change in a different carrier.
type InviteMembershipSource struct {
	Direct         *granteffect.Direct
	Binding        *granteffect.Binding
	ProjectedRules *domain.Rules
	ExpiresAt      *time.Time
	Pending        bool
}

type inviteCarrierGrant struct {
	recipient domain.Subject
	binding   *granteffect.Binding
	authored  granteffect.MetadataDelta
	projected *granteffect.MetadataDelta
	pending   bool
	expiresAt *time.Time
}

type inviteHierarchyReview struct {
	image       *granteffect.InviteMembershipEffects
	work        *granteffect.ProofBudget
	rows        []inviteCarrierGrant
	stable      map[domain.Subject][]int
	count, size int
}

func (r *inviteHierarchyReview) add(row inviteCarrierGrant) error {
	if len(r.rows) >= granteffect.MaxEffects || !r.work.Charge(1) {
		return kaname.ErrSourceReadLimit
	}
	account := func(delta granteffect.MetadataDelta) error {
		for _, set := range []granteffect.Set{delta.Before, delta.After} {
			n, bytes, _ := set.Cost()
			r.count += n
			r.size += bytes
			if r.count > granteffect.MaxEffects || r.size > granteffect.MaxInputBytes {
				return kaname.ErrSourceReadLimit
			}
			if !set.Complete() {
				for _, obstacle := range set.Obligations() {
					if obstacle.Code == "structural_limit" {
						return kaname.ErrSourceReadLimit
					}
				}
				return kaname.ErrSourceUnconfirmed
			}
		}
		return nil
	}
	if err := account(row.authored); err != nil {
		return err
	}
	if row.projected != nil {
		if err := account(*row.projected); err != nil {
			return err
		}
	}
	if !row.pending && row.projected == nil {
		r.stable[row.recipient] = append(r.stable[row.recipient], len(r.rows))
	}
	r.rows = append(r.rows, row)
	return nil
}

func (r *inviteHierarchyReview) added(i int, delta granteffect.MetadataDelta) (granteffect.Set, error) {
	row := r.rows[i]
	var old granteffect.UnionBuilder
	if err := old.Add(delta.Before); err != nil {
		return granteffect.Set{}, kaname.ErrSourceReadLimit
	}
	for _, j := range r.stable[row.recipient] {
		if !r.work.Charge(1) {
			return granteffect.Set{}, kaname.ErrSourceReadLimit
		}
		prior := r.rows[j]
		if i == j || (prior.expiresAt != nil && (row.expiresAt == nil || prior.expiresAt.Before(*row.expiresAt))) {
			continue
		}
		if err := old.Add(prior.authored.Before); err != nil {
			return granteffect.Set{}, kaname.ErrSourceReadLimit
		}
	}
	effect, err := r.image.AddedEffects(old.Build(), delta.After, r.work)
	if errors.Is(err, granteffect.ErrUnionLimit) {
		return granteffect.Set{}, kaname.ErrSourceReadLimit
	}
	if err != nil {
		return granteffect.Set{}, kaname.ErrSourceUnconfirmed
	}
	return effect, nil
}

// RequireInviteMembershipGrant checks the change on the user object and any
// model descendants for each held recipient. Actor admission, complete source
// capture, global invite renewal and the optional project binding belong to
// the calling transaction.
func RequireInviteMembershipGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, user domain.User, exists bool, previous []domain.Account,
	account domain.Account, cluster domain.ClusterID, sources []InviteMembershipSource, work *granteffect.ProofBudget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() || work == nil ||
		actor.Validate() != nil || actor.ID == "*" || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) || len(sources) == 0 {
		return unavailable()
	}
	if len(sources) > granteffect.MaxEffects || !work.Charge(len(sources)) {
		return kaname.ErrSourceReadLimit
	}
	image, err := w.SemanticBundle().PrepareInviteMembership(user, exists, previous, account, cluster)
	if errors.Is(err, granteffect.ErrUnionLimit) {
		return kaname.ErrSourceReadLimit
	}
	if err != nil {
		return kaname.ErrSourceUnconfirmed
	}
	r := inviteHierarchyReview{image: image, work: work, stable: make(map[domain.Subject][]int)}
	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		if (src.Direct == nil) == (src.Binding == nil) || (src.Direct != nil && src.ProjectedRules != nil) {
			return kaname.ErrSourceUnconfirmed
		}
		if src.ExpiresAt != nil && !src.ExpiresAt.After(w.AuthorityFence().DecisionAt()) {
			continue
		}
		if src.Direct != nil {
			err := r.add(inviteCarrierGrant{recipient: src.Direct.Recipient, authored: image.Direct(*src.Direct, work), pending: src.Pending, expiresAt: src.ExpiresAt})
			if err != nil {
				return err
			}
			continue
		}
		holders, err := domain.NormalizeSubjects(src.Binding.Subjects, "", "")
		if err != nil || len(holders) == 0 {
			return kaname.ErrSourceUnconfirmed
		}
		if len(holders) > granteffect.MaxEffects-len(r.rows) || !work.Charge(len(holders)) {
			return kaname.ErrSourceReadLimit
		}
		for _, holder := range holders {
			if err := ctx.Err(); err != nil {
				return err
			}
			b := *src.Binding
			b.Recipient, b.Subjects = holder, holders
			if _, err := validateProposed(b); err != nil {
				return err
			}
			row := inviteCarrierGrant{recipient: holder, binding: &b, authored: image.Binding(b, work), pending: src.Pending, expiresAt: src.ExpiresAt}
			if src.ProjectedRules != nil {
				p := b
				p.Role.Rules = *src.ProjectedRules
				projected := image.Binding(p, work)
				row.projected = &projected
			}
			if err := r.add(row); err != nil {
				return err
			}
		}
	}
	scope := domain.ScopeAnchor{Type: "account", ID: string(account.ID)}
	var changes []InitialRegistrationGrant
	for i, row := range r.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		authored, err := r.added(i, row.authored)
		if err != nil {
			return err
		}
		n, _, _ := authored.Cost()
		change := InitialRegistrationGrant{Recipient: row.recipient, Binding: row.binding, Authored: authored, ExpiresAt: row.expiresAt}
		if row.projected != nil {
			projected, err := r.added(i, *row.projected)
			if err != nil {
				return err
			}
			count, _, _ := projected.Cost()
			if count > 0 {
				change.Materialized = &projected
				n += count
			}
		}
		if n > 0 {
			changes = append(changes, change)
		}
	}
	if len(changes) == 0 {
		return ctx.Err()
	}
	return requireInitialObjectGrant(ctx, w, actor, scope, work, changes)
}
