// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// The command, when present, obtains its insertion and event waits before
// the final Grant clock. The same source lifetime owns the assessment and body.
type groupCreationGrantReview struct {
	policy  *GrantPolicyWriters
	plan    *policyPlan
	image   *granteffect.GroupCreationEffects
	effects initialRegistrationGrantEffects
	work    *granteffect.ProofBudget
	scopes  []domain.ScopeAnchor
}

func (c *groupCreationCensus) prepareGrantReview(ctx context.Context, repo *Repository, gen1 bool) (*groupCreationGrantReview, error) {
	bundle := c.held.source.lifetime.bundle
	if repo == nil || (gen1 && repo.fullContract != nil) || (!gen1 && !repo.fullContractMatches(bundle)) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	image, err := bundle.PrepareGroupCreation(c.group, c.account, domain.ClusterSingletonID)
	if err != nil {
		return nil, err
	}
	r := &groupCreationGrantReview{policy: &GrantPolicyWriters{repo: repo, bundle: bundle}, image: image, work: granteffect.NewProofBudget(),
		scopes: []domain.ScopeAnchor{{Type: "account", ID: string(c.group.AccountID)}, {Type: "cluster", ID: domain.ClusterSingletonID}}}
	r.effects, err = c.held.compileInitialObjectGrants(ctx, r.work, image.Direct, image.Binding)
	if err != nil {
		return nil, err
	}
	request := policyWriteRequest{
		remainingReceiptBytes: c.held.source.remainingBytes,
		kind:                  kaname.AuthorityGroup,
		actor:                 c.actor,
		global:                true,
		owners:                []kaname.AuthorityOwnerRef{{Kind: "account", ID: string(c.group.AccountID)}},
		nativeQuestions:       newNativePolicyQuestions(),
	}
	if gen1 {
		request.kind = kaname.AuthorityResource
	}
	// GroupService.Create declares editor on its account_id.
	if err := request.nativeQuestions.add(c.actor, "editor", "account", string(c.group.AccountID)); err != nil {
		return nil, err
	}
	r.plan, err = c.held.captureInitialObjectIssuer(ctx, repo, r.scopes, r.scopes[0], request)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Keep the authority writer and its decision inside one invocation. The
// private SQL command can only consume a successful decision on this tx.
func (c *groupCreationCensus) checkGrantInTransaction(ctx context.Context, tx pgx.Tx, cmd *groupCreationCommand) error {
	if (cmd != nil && cmd.census != c) || c == nil || c.review == nil || c.held == nil || c.held.source == nil || tx == nil {
		return kaname.ErrSourceUnconfirmed
	}
	r, source := c.review, c.held.source
	plan := r.plan
	life := source.lifetime
	if life == nil || life.conn != tx.Conn() || life.ended || !source.sealed || life.prepared != nil || plan == nil || plan.native == nil || plan.producers == nil ||
		plan.request.actor != c.actor || plan.nativeBudget != source.budget || r.policy.bundle != life.bundle {
		return kaname.ErrSourceUnconfirmed
	}
	intent := plan.intent(life.bundle)
	if intent.Plan.Mode != kaname.AuthorityFenceGlobal || len(intent.Owners) != 1 ||
		intent.Owners[0] != (kaname.AuthorityOwnerRef{Kind: "account", ID: string(c.group.AccountID)}) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := validateAuthorityIntent(intent); err != nil {
		return err
	}
	var w *authorityWriteTx
	var err error
	if r.policy.repo.fullContract == nil {
		if intent.Kind != kaname.AuthorityResource || cmd == nil || cmd.enrollment == nil ||
			cmd.enrollment.policy.repo != r.policy.repo || cmd.enrollment.policy.bundle != life.bundle {
			return kaname.ErrSourceUnconfirmed
		}
		w, err = cmd.enterGen1(ctx, tx, plan)
	} else {
		if intent.Kind != kaname.AuthorityGroup || !r.policy.repo.fullContractMatches(life.bundle) {
			return kaname.ErrSourceUnconfirmed
		}
		var owners []byte
		owners, err = json.Marshal(intent.Owners)
		if err == nil {
			w, err = r.policy.repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, nil, false, "decision", plan)
		}
	}
	if err != nil {
		return err
	}
	// Acquire issuer epochs before any RC observations. The second call
	// stamps the already-held epochs after the last source checkpoint.
	if err = r.policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return err
	}
	if cmd != nil {
		if err = cmd.prewait(ctx, w); err != nil {
			return err
		}
	}
	if err = c.recheckBeforeDecision(ctx, w); err != nil {
		return err
	}
	projections, err := c.held.observeRoleProjections(ctx, w)
	if err != nil {
		return err
	}
	// Repeat the complete ordered cohort, including the empty page. Point
	// lookups of positive receipts do not detect new issuer sources.
	index := 0
	err = visitActorReceiptPopulation(ctx, tx, c.actor, source.budget, source.remainingBytes, func(row producerReceiptWitness) error {
		if index >= len(plan.producers.receipts) || row != plan.producers.receipts[index] {
			return kaname.ErrAuthorityClassificationChanged
		}
		index++
		return nil
	})
	if err != nil {
		return err
	}
	if index != len(plan.producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	if err = r.policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return err
	}
	if err = life.bind(w); err != nil {
		return err
	}
	semantic := &plannedSemanticWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, life.bundle), actor: c.actor, nativeDeclared: len(plan.native.questions) != 0}
	if !life.valid(w, life.bundle) || !semantic.validActor(c.actor) || w.nativeRead == nil || w.nativeRead.boundary != plan.native || w.producerBudget != source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	if err = c.checkGrantAt(ctx, semantic, projections); err != nil {
		return err
	}
	if cmd != nil {
		return cmd.apply(ctx, semantic)
	}
	return ctx.Err()
}

func (c *groupCreationCensus) checkGrantAt(ctx context.Context, w *plannedSemanticWriteTx, projections map[domain.RoleID]bool) error {
	r := c.review
	life := c.held.source.lifetime
	if !life.valid(w.authorityWriteTx, w.bundle) || !w.validActor(c.actor) {
		return kaname.ErrSourceUnconfirmed
	}
	account := r.scopes[0]
	if account.Type != "account" {
		return kaname.ErrSourceUnconfirmed
	}
	if err := w.requireActiveEffect(ctx, domain.AccountID(account.ID), c.held.source.budget); err != nil {
		return err
	}
	allowed, err := w.SemanticRelationChecker().Check(ctx, subjectPolicyKey(c.actor), "editor", "account:"+account.ID)
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	pointers := map[domain.MembershipTuple]bool{{Object: "account:" + account.ID, Relation: "cluster", User: "cluster:" + domain.ClusterSingletonID}: true}
	image := struct {
		Group   domain.Group
		Account domain.Account
	}{c.group, c.account}
	if err := checkInitialObjectAncestorFacts(ctx, c.held, &r.effects, life.at, r.work, r.scopes, account, pointers, image, r.image.Direct); err != nil {
		return err
	}
	sources, err := c.held.nativeCreationSources(&r.effects, life.at, projections)
	if err != nil {
		return err
	}
	return grantpolicy.RequireGroupCreationGrant(ctx, w, c.actor, c.group, c.account, domain.ClusterSingletonID, sources, r.work)
}

func (held *initialRegistrationCapture) nativeCreationSources(effects *initialRegistrationGrantEffects, at time.Time,
	projections map[domain.RoleID]bool,
) ([]grantpolicy.NativeCreationSource, error) {
	var sources []grantpolicy.NativeCreationSource
	if held.accountOwner != (granteffect.Direct{}) {
		sources = append(sources, grantpolicy.NativeCreationSource{Direct: &held.accountOwner})
	}
	for i := range effects.clusterAdmins {
		admin := &effects.clusterAdmins[i]
		sources = append(sources, grantpolicy.NativeCreationSource{Direct: &admin.source, ExpiresAt: admin.expiresAt})
	}
	for i := range effects.scopeRelations {
		g := &effects.scopeRelations[i]
		if g.binding.Status != domain.AccessBindingStatusRevoked {
			sources = append(sources, grantpolicy.NativeCreationSource{Direct: &g.source, ExpiresAt: g.binding.ExpiresAt})
		}
	}
	for i := range held.bindings {
		carrier := &held.bindings[i]
		if (carrier.expiresAt == nil || carrier.expiresAt.After(at)) && !projections[carrier.binding.Role.ID] {
			return nil, kaname.ErrSourceUnconfirmed
		}
		// Pending carriers may increase NEW. Only the separate held issuer
		// plan may supply standing and existing actor authorities.
		b := carrier.binding
		b.Role.Rules = carrier.authoredRules
		source := grantpolicy.NativeCreationSource{Binding: &b, ExpiresAt: carrier.expiresAt}
		if !reflect.DeepEqual(carrier.authoredRules, carrier.binding.Role.Rules) {
			source.ProjectedRules = &carrier.binding.Role.Rules
		}
		sources = append(sources, source)
	}
	return sources, nil
}
