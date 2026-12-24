// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type membershipAccessWitness struct {
	pair            grantsource.MembershipResumePair
	accountRevision int64
	suspended       bool
}

type membershipAccessPolicyPlan struct {
	writers *GrantPolicyWriters
	policy  *policyPlan
	login   membershipAccessLogin
	target  membershipAccessWitness
	change  domain.MembershipAccessChange
	replay  bool
	resume  *membershipResumePlan
}

// A replay is selected by the signed receipt lookup and compared again
// after entering. It carries the current witness, independently of the
// phase and revision recorded on the original operation.
func (p *GrantPolicyWriters) discoverMembershipAccessPolicy(ctx context.Context, tx pgx.Tx, login membershipAccessLogin,
	change domain.MembershipAccessChange, witness membershipAccessWitness, replay bool,
) (*membershipAccessPolicyPlan, error) {
	if p == nil || p.repo == nil || p.bundle.Validate() != nil || p.captureProducers || tx == nil ||
		!change.Valid() || !login.valid() || login.account != change.Account || !witness.valid(change, login.actor) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(login.actor)}
	budget := preparedAdministrativeReadBudget(ctx)
	out := &membershipAccessPolicyPlan{writers: p, login: login, target: witness, change: change, replay: replay}
	if !replay && change.Reason == domain.ResumeAfterAbuse && witness.matchesTransition(change) {
		resume, err := p.discoverMembershipResume(ctx, tx, actor, witness.pair, witness.accountRevision, budget)
		if err != nil {
			return nil, err
		}
		out.resume, out.policy = resume, resume.plan
		return out, nil
	}
	request, err := membershipAccessCommandQuestions(actor, change, witness)
	if err != nil {
		return nil, err
	}
	out.policy, err = p.discoverPolicyPlanWithRows(ctx, tx, request, 0, budget)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (w membershipAccessWitness) valid(change domain.MembershipAccessChange, actor domain.UserID) bool {
	pair := w.pair
	return pair.AccountID == change.Account && pair.MembershipID == change.Membership &&
		nativeQuestionToken(string(pair.MembershipID)) && nativeQuestionToken(string(pair.UserID)) &&
		nativeQuestionToken(pair.Incarnation) && (change.Reason == domain.SuspendForAbuse || pair.UserID != actor) &&
		w.accountRevision >= 0 &&
		pair.Revision >= 0 && (!w.suspended || pair.Revision > 0)
}

func (w membershipAccessWitness) matchesTransition(change domain.MembershipAccessChange) bool {
	if change.Reason == domain.SuspendForAbuse {
		return !w.suspended
	}
	return change.Reason == domain.ResumeAfterAbuse && w.suspended && change.ExpectedRevision == w.pair.Revision
}

func membershipAccessCommandRelation(reason domain.AccountAccessReason) (string, error) {
	switch reason {
	case domain.SuspendForAbuse:
		return "member_remover", nil
	case domain.ResumeAfterAbuse:
		return "editor", nil
	default:
		return "", kaname.ErrCanonicalSourceInvalid
	}
}

func membershipAccessCommandQuestions(actor domain.Subject, change domain.MembershipAccessChange,
	target membershipAccessWitness,
) (policyWriteRequest, error) {
	var empty policyWriteRequest
	if actor.Type != domain.SubjectTypeUser || !change.Valid() || !target.valid(change, domain.UserID(actor.ID)) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	relation, err := membershipAccessCommandRelation(change.Reason)
	if err != nil {
		return empty, err
	}
	questions := newNativePolicyQuestions()
	if err := questions.add(actor, relation, "account", string(change.Account)); err != nil {
		return empty, err
	}
	return policyWriteRequest{
		actor: actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: questions,
		mutationSubjects:   []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target.pair.UserID)}},
		additionalAccounts: []domain.AccountID{change.Account},
	}, nil
}

// The signed entry holds the login and command records before calling require.
// Policy protection samples the final clock after its own waits. Pair, login,
// verdict and any expansion proof then use the same primary transaction.
func (p *membershipAccessPolicyPlan) require(ctx context.Context, w *authorityWriteTx, work *granteffect.ProofBudget, apply bool) (time.Time, error) {
	var zero time.Time
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if p == nil || p.writers == nil || p.policy == nil || p.policy.native == nil ||
		p.policy.native.bundle != p.writers.bundle || p.policy.nativeBudget == nil || !p.policy.global ||
		w == nil || w.closed || w.writeTx == nil || w.tx == nil ||
		w.fence.mode != kaname.AuthorityFenceGlobal || w.fence.decisionAt.IsZero() {
		return zero, kaname.ErrSourceUnconfirmed
	}
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(p.login.actor)}
	if apply && p.replay || p.policy.request.actor != actor || p.login.account != p.change.Account || !p.login.valid() ||
		!p.target.valid(p.change, p.login.actor) {
		return zero, kaname.ErrSourceUnconfirmed
	}
	if err := verifyMembershipAccessPolicyBarriers(ctx, w.tx, p.policy.nativeBudget); err != nil {
		return zero, err
	}
	if err := p.writers.protectPolicyPlan(ctx, w, p.policy); err != nil {
		return zero, err
	}
	at := w.fence.decisionAt
	if err := chargeNativePolicyBudget(p.policy.nativeBudget, 4, 1); err != nil {
		return zero, err
	}
	current, err := readMembershipAccessWitness(ctx, w.tx, p.change.Membership, p.change.Account, false)
	if err != nil {
		return zero, err
	}
	if current != p.target {
		return zero, kaname.ErrAuthorityClassificationChanged
	}
	if err := chargeNativePolicyBudget(p.policy.nativeBudget, 4, 4); err != nil {
		return zero, err
	}
	live, err := p.login.current(ctx, w.tx, at)
	if err != nil {
		return zero, err
	}
	if !live {
		return zero, iamerr.ErrPermissionDenied
	}
	if apply {
		w.startAuthorityWindow(actor)
	}
	planned := &plannedSemanticWriteTx{
		semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, p.writers.bundle),
		actor:                    actor,
		nativeDeclared:           true,
	}
	if p.replay || p.change.Reason == domain.SuspendForAbuse || !current.matchesTransition(p.change) {
		if err := requireMembershipAccessCommand(ctx, planned, p.change, at); err != nil {
			return zero, err
		}
		if !p.replay && !current.matchesTransition(p.change) {
			return zero, iamerr.ErrFailedPrecondition
		}
		if apply {
			if err := w.commandWindow.seal(w, actor); err != nil {
				return zero, err
			}
		}
		return at, ctx.Err()
	}
	if p.resume == nil || p.resume.plan != p.policy || p.resume.sources == nil || work == nil {
		return zero, kaname.ErrSourceUnconfirmed
	}
	held, err := p.resume.sources.recheck(ctx, w.tx, p.policy.nativeBudget)
	if err != nil {
		return zero, err
	}
	decision, err := p.resume.bind(ctx, planned, held, work)
	if err != nil {
		return zero, err
	}
	if err := decision.requireGrant(ctx, at); err != nil {
		return zero, err
	}
	if apply {
		if err := w.commandWindow.seal(w, actor); err != nil {
			return zero, err
		}
	}
	return at, ctx.Err()
}

func requireMembershipAccessCommand(ctx context.Context, w *plannedSemanticWriteTx, change domain.MembershipAccessChange, at time.Time) error {
	relation, err := membershipAccessCommandRelation(change.Reason)
	if err != nil {
		return err
	}
	view, err := w.MembershipResumeIssuer(ctx, w.actor, at)
	if err != nil {
		return err
	}
	allowed, err := view.SemanticRelationChecker().Check(ctx, subjectPolicyKey(w.actor), relation, "account:"+string(change.Account))
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	return ctx.Err()
}

func verifyMembershipAccessPolicyBarriers(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget) error {
	if err := chargeNativePolicyBudget(budget, 2, 1); err != nil {
		return err
	}
	var held bool
	err := tx.QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
  AND current_setting('transaction_isolation')='read committed'
  AND (SELECT count(DISTINCT classid)=2 FROM pg_catalog.pg_locks
       WHERE pid=pg_backend_pid() AND locktype='advisory' AND mode='ExclusiveLock' AND granted
         AND classid IN (1262569283::oid,1262569292::oid) AND objid=0 AND objsubid=2)`).Scan(&held)
	if err != nil {
		return err
	}
	if !held {
		return fmt.Errorf("%w: membership access has no held global writer barrier", kaname.ErrSourceUnconfirmed)
	}
	return nil
}
