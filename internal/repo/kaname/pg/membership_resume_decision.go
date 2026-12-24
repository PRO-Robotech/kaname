// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// The command binds these coordinates at admission. A new membership of
// the same user has the same public ID and a different incarnation.
type membershipResumeDecision struct {
	*plannedSemanticWriteTx
	held            *membershipResumeHeldSources
	pair            grantsource.MembershipResumePair
	operator        domain.Subject
	accountRevision int64
	owners          restoreRegistrationOwners
	work            *granteffect.ProofBudget
}

var _ grantpolicy.MembershipResumeAuthorityWriter = (*membershipResumeDecision)(nil)

func (d *membershipResumeDecision) protects(actor domain.Subject, pair grantsource.MembershipResumePair, at time.Time) bool {
	if d == nil || d.held == nil || d.held.sources == nil || d.held.tx == nil || d.held.budget == nil || d.work == nil ||
		actor != d.operator || actor.Type != domain.SubjectTypeUser || actor.ID == domain.SubjectID(pair.UserID) ||
		pair.MembershipID == "" || pair.UserID == "" || !domain.IsAccountID(string(pair.AccountID)) ||
		pair.Incarnation == "" || pair.Revision <= 0 || pair != d.pair ||
		pair != d.held.sources.population.Pair || d.accountRevision < 0 ||
		d.accountRevision != d.held.sources.accountRevision || !at.After(d.held.sources.population.Cutoff) {
		return false
	}
	view := membershipResumeIssuer{plannedSemanticWriteTx: d.plannedSemanticWriteTx, at: at}
	if !view.holdsDecision() || !d.validActor(actor) || d.actor != actor || d.tx != d.held.tx || d.producerBudget != d.held.budget {
		return false
	}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	return d.policyGuards[subjectPolicyKey(actor)] && d.policyGuards[subjectPolicyKey(target)]
}

// Both the physical proof and the operator proof spend the same budget.
func (d *membershipResumeDecision) HeldMembershipResume(ctx context.Context, actor domain.Subject,
	pair grantsource.MembershipResumePair, at time.Time,
) (grantpolicy.MembershipResumeGrantSources, error) {
	if err := ctx.Err(); err != nil {
		return grantpolicy.MembershipResumeGrantSources{}, err
	}
	if !d.protects(actor, pair, at) {
		return grantpolicy.MembershipResumeGrantSources{}, kaname.ErrSourceUnconfirmed
	}
	return d.held.grantSources(ctx, d.semanticAuthorityWriteTx, pair, at, d.work, d.owners)
}

func (d *membershipResumeDecision) requireGrant(ctx context.Context, at time.Time) error {
	if d == nil || !d.protects(d.operator, d.pair, at) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := grantpolicy.RequireMembershipResumeGrant(ctx, d, d.operator, d.pair, d.work); err != nil {
		return err
	}
	if !d.protects(d.operator, d.pair, at) {
		return kaname.ErrSourceUnconfirmed
	}
	return ctx.Err()
}
