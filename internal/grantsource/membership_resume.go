// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantsource

import (
	"context"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// MembershipResumePair is the suspended pair confirmed by the caller's
// repository snapshot. Incarnation identifies the active membership row.
// Revision is the last access-state revision of the account and user pair.
type MembershipResumePair struct {
	MembershipID domain.MembershipID
	AccountID    domain.AccountID
	UserID       domain.UserID
	Incarnation  string
	Revision     int64
}

// MembershipResumePopulation captures eligible physical carriers at Cutoff,
// including independent paths needed when comparing the effects before and
// after resume. The writer must repeat the capture under its decision fence.
type MembershipResumePopulation struct {
	Pair     MembershipResumePair
	Cutoff   time.Time
	Groups   []domain.Group
	Bindings []MembershipResumeBinding
}

type MembershipResumeBinding struct {
	BindingSource
	Anchor         domain.ScopeAnchor
	AnchorAccount  domain.AccountID
	CarrierAccount domain.AccountID // group owner, empty for a direct recipient
}

// DependsOnMembership marks a path for the before/after comparison. The
// operator supplies the canonical owner of the individual effect, or an
// empty account for a confirmed global effect. A cluster grant skips the
// target-account gate, but still depends on any group edge used to reach it.
func (b MembershipResumeBinding) DependsOnMembership(account, effectOwner domain.AccountID) bool {
	if account == "" {
		return false
	}
	if b.CarrierAccount == account {
		return true
	}
	if b.Anchor.Type == "cluster" {
		return false
	}
	if effectOwner == "" {
		effectOwner = b.AnchorAccount
	}
	return effectOwner == account
}

// CaptureMembershipResumePopulation reads physical binding and group rows using
// the existing restoration census and its shared read budget. Use a reader
// from the same internal snapshot that confirmed the pair and cutoff.
func CaptureMembershipResumePopulation(ctx context.Context, r bindingSourceReader, pair MembershipResumePair, cutoff time.Time) (MembershipResumePopulation, error) {
	if r == nil || pair.MembershipID == "" || !domain.IsAccountID(string(pair.AccountID)) || pair.Incarnation == "" || pair.Revision <= 0 {
		return MembershipResumePopulation{}, ErrBindingSourceInvalid
	}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	budget := restoreBindingReadBudget(r)
	captured, err := captureRestorePopulation(ctx, r, target, cutoff, budget)
	if err != nil {
		return MembershipResumePopulation{}, err
	}
	out := MembershipResumePopulation{Pair: pair, Cutoff: cutoff, Groups: captured.Groups}
	groupOwners := make(map[domain.GroupID]domain.AccountID, len(captured.Groups))
	for _, g := range captured.Groups {
		if !domain.IsAccountID(string(g.AccountID)) {
			return MembershipResumePopulation{}, fmt.Errorf("%w: group %s owner", ErrBindingSourceInvalid, g.ID)
		}
		groupOwners[g.ID] = g.AccountID
	}
	anchorOwners := make(map[domain.ScopeAnchor]domain.AccountID)
	for _, source := range captured.Bindings {
		anchor := domain.ScopeAnchor{Type: string(source.Binding.ResourceType), ID: source.Binding.ResourceID}
		owner, seen := anchorOwners[anchor]
		if !seen {
			owner, err = membershipResumeAnchorOwner(ctx, r, anchor, budget)
			if err != nil {
				return MembershipResumePopulation{}, err
			}
			anchorOwners[anchor] = owner
		}
		var carrierOwner domain.AccountID
		if source.Recipient.IsGroup() {
			carrierOwner = groupOwners[domain.GroupID(source.Recipient.ID)]
			if carrierOwner == "" {
				return MembershipResumePopulation{}, fmt.Errorf("%w: binding %s group owner", ErrBindingSourceInvalid, source.Binding.ID)
			}
		}
		out.Bindings = append(out.Bindings, MembershipResumeBinding{
			BindingSource: source, Anchor: anchor, AnchorAccount: owner, CarrierAccount: carrierOwner,
		})
	}
	return out, nil
}

func membershipResumeAnchorOwner(ctx context.Context, r bindingSourceReader, anchor domain.ScopeAnchor, budget *sourceBudget) (domain.AccountID, error) {
	if !domain.IsScopeAnchorKind(anchor.Type) || domain.DeriveFromResourceType(anchor.Type).ValidateAgainst(anchor.Type, anchor.ID) != nil {
		return "", fmt.Errorf("%w: noncanonical binding anchor", ErrBindingSourceInvalid)
	}
	if anchor.Type == "cluster" {
		return "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !budget.charge(1) {
		return "", ErrBindingSourceLimit
	}
	if anchor.Type == "project" {
		p, err := r.Projects().Get(ctx, domain.ProjectID(anchor.ID))
		if err != nil {
			return "", fmt.Errorf("membership resume project anchor: %w", err)
		}
		if string(p.ID) != anchor.ID || !domain.IsAccountID(string(p.AccountID)) {
			return "", fmt.Errorf("%w: project anchor owner", ErrBindingSourceInvalid)
		}
		return p.AccountID, nil
	}
	a, err := r.Accounts().Get(ctx, domain.AccountID(anchor.ID))
	if err != nil {
		return "", fmt.Errorf("membership resume account anchor: %w", err)
	}
	if string(a.ID) != anchor.ID {
		return "", fmt.Errorf("%w: account anchor owner", ErrBindingSourceInvalid)
	}
	return a.ID, nil
}
