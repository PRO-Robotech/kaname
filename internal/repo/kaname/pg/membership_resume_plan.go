// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

// A repeatable-read plan bounds the questions allowed later. Only the
// protected writer on primary may answer them. A group's account can
// differ from the account of the effect, so this is a global decision.
type membershipResumePlan struct {
	plan    *policyPlan
	sources *membershipResumeSources
	owners  restoreRegistrationOwners
	bundle  *granteffect.Bundle
}

func (p *GrantPolicyWriters) discoverMembershipResume(ctx context.Context, tx pgx.Tx, actor domain.Subject,
	pair grantsource.MembershipResumePair, accountRevision int64, budget *relverdict.AdministrativeReadBudget,
) (*membershipResumePlan, error) {
	if p == nil || p.bundle == nil || p.captureProducers || actor.Type != domain.SubjectTypeUser ||
		actor.Validate() != nil || actor.ID == "*" || actor.ID == domain.SubjectID(pair.UserID) || pair.Incarnation == "" ||
		tx == nil || budget == nil || accountRevision < 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	s, err := discoverMembershipResumeSources(ctx, tx, membershipResumeTarget{
		membership: pair.MembershipID, account: pair.AccountID, user: pair.UserID,
		incarnation: pair.Incarnation, revision: pair.Revision,
	}, budget)
	if err != nil {
		return nil, err
	}
	if s.population.Pair != pair || s.accountRevision != accountRevision {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	owners, err := readRestoreRegistrationOwners(ctx, tx, p.bundle, target, budget, func(domain.AccountID) error { return nil })
	if err != nil {
		return nil, err
	}
	req, err := membershipResumeQuestions(actor, s.population, owners)
	if err != nil {
		return nil, err
	}
	plan, err := p.discoverPolicyPlanWithRows(ctx, tx, req, 0, budget)
	if err != nil {
		return nil, err
	}
	return &membershipResumePlan{plan: plan, sources: s, owners: owners, bundle: p.bundle}, nil
}

func membershipResumeQuestions(actor domain.Subject, pop grantsource.MembershipResumePopulation,
	owners restoreRegistrationOwners,
) (policyWriteRequest, error) {
	var empty policyWriteRequest
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pop.Pair.UserID)}
	if actor.Type != domain.SubjectTypeUser || actor == target || target.Validate() != nil || target.ID == "*" ||
		!domain.IsAccountID(string(pop.Pair.AccountID)) || pop.Cutoff.IsZero() {
		return empty, kaname.ErrSourceUnconfirmed
	}
	q := newNativePolicyQuestions()
	if err := q.add(actor, "editor", "account", string(pop.Pair.AccountID)); err != nil {
		return empty, err
	}
	var roles []domain.RoleID
	for _, path := range pop.Bindings {
		if end := path.Binding.ExpiresAt; end != nil && !end.After(pop.Cutoff) {
			continue
		}
		if path.Role == nil {
			if err := q.scopeAdmin(actor, path.Anchor); err != nil {
				return empty, err
			}
			if err := q.createBinding(actor, path.Anchor); err != nil {
				return empty, err
			}
			continue
		}
		if err := q.binding(actor, path.Anchor, path.Role.ID); err != nil {
			return empty, err
		}
		if path.CapabilityVersion == 1 {
			_, caps, err := domain.SplitGrantCapabilityRules(path.Role.Rules)
			if err != nil {
				return empty, err
			}
			if err = q.accessLabelCapabilities(actor, path.Anchor, caps); err != nil {
				return empty, err
			}
		}
		roles = append(roles, path.Role.ID)
	}
	if err := owners.declare(actor, q); err != nil {
		return empty, err
	}
	slices.Sort(roles)
	return policyWriteRequest{
		actor: actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: q,
		readRoles: slices.Compact(roles), mutationSubjects: []domain.Subject{target},
		additionalAccounts: []domain.AccountID{pop.Pair.AccountID},
	}, nil
}

// bind requires the writer protected by protectPolicyPlan and the census
// re-read under both global barriers. Registration evidence is compared
// when the exact effects are read, using the same read budget.
func (p *membershipResumePlan) bind(ctx context.Context, w *plannedSemanticWriteTx, held *membershipResumeHeldSources,
	work *granteffect.ProofBudget,
) (*membershipResumeDecision, error) {
	if p == nil || p.plan == nil || p.sources == nil || held == nil || held.origin != p.sources ||
		held.sources == nil || w == nil ||
		w.semanticAuthorityWriteTx == nil || w.authorityWriteTx == nil || w.writeTx == nil || w.closed ||
		p.plan.native == nil || w.nativeRead == nil || w.nativeRead.boundary != p.plan.native ||
		p.plan.population == nil || w.population != p.plan.population || w.bundle != p.bundle || held.budget != p.plan.nativeBudget {
		return nil, kaname.ErrSourceUnconfirmed
	}
	pair := p.sources.population.Pair
	d := &membershipResumeDecision{plannedSemanticWriteTx: w, held: held, pair: pair,
		operator: p.plan.request.actor, accountRevision: p.sources.accountRevision, owners: p.owners, work: work}
	if !d.protects(d.operator, pair, w.fence.decisionAt) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d, nil
}
