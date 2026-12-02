// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type serviceAccountCreationGrantReview struct {
	census  *serviceAccountCreationCensus
	plan    *policyPlan
	scopes  []domain.ScopeAnchor
	method  string
	image   *granteffect.ServiceAccountCreationEffects
	effects initialRegistrationGrantEffects
	work    *granteffect.ProofBudget
}

func (c *serviceAccountCreationCensus) prepareGrantReview(ctx context.Context, policy *GrantPolicyWriters) (*serviceAccountCreationGrantReview, error) {
	if c == nil || c.held == nil || c.held.source == nil || c.held.source.lifetime == nil ||
		policy == nil || policy.repo == nil || policy.bundle != c.held.source.lifetime.bundle {
		return nil, kaname.ErrSourceUnconfirmed
	}
	method, ok := policy.bundle.ContainerVerb("iam.serviceAccount", "create")
	if !ok || method.ParentType != "account" || method.Relation == "" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	image, err := policy.bundle.PrepareServiceAccountCreation(c.target, c.account, domain.ClusterSingletonID)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	account := domain.ScopeAnchor{Type: "account", ID: string(c.account.ID)}
	r := &serviceAccountCreationGrantReview{
		census: c, image: image, method: method.Relation, work: granteffect.NewProofBudget(),
		scopes: []domain.ScopeAnchor{account, {Type: "cluster", ID: domain.ClusterSingletonID}},
	}
	r.effects, err = c.held.compileInitialObjectGrants(ctx, r.work, image.Direct, image.Binding)
	if err != nil {
		return nil, err
	}
	questions := newNativePolicyQuestions()
	if err := questions.add(c.actor, r.method, account.Type, account.ID); err != nil {
		return nil, err
	}
	request := policyWriteRequest{
		remainingReceiptBytes: c.held.source.remainingBytes, kind: kaname.AuthorityResource,
		actor: c.actor, global: true, owners: []kaname.AuthorityOwnerRef{{Kind: "account", ID: account.ID}},
		nativeQuestions: questions,
	}
	r.plan, err = c.held.captureInitialObjectIssuer(ctx, policy.repo, r.scopes, account, request)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *serviceAccountCreationGrantReview) checkGrantAt(ctx context.Context, w *plannedSemanticWriteTx, projections map[domain.RoleID]bool) error {
	if r == nil || r.census == nil || r.plan == nil || w == nil {
		return kaname.ErrSourceUnconfirmed
	}
	c := r.census
	life := c.held.source.lifetime
	if !life.valid(w.authorityWriteTx, w.bundle) || !w.validActor(c.actor) ||
		w.fence.mode != kaname.AuthorityFenceGlobal || w.nativeRead == nil || w.nativeRead.boundary != r.plan.native ||
		w.producerBudget != c.held.source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	account := r.scopes[0]
	allowed, err := w.SemanticRelationChecker().Check(ctx, subjectPolicyKey(c.actor), r.method, account.Type+":"+account.ID)
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	pointers := map[domain.MembershipTuple]bool{{Object: "account:" + account.ID, Relation: "cluster", User: "cluster:" + domain.ClusterSingletonID}: true}
	image := struct {
		ServiceAccount domain.ServiceAccount
		Account        domain.Account
	}{c.target, c.account}
	if err := checkInitialObjectAncestorFacts(ctx, c.held, &r.effects, life.at, r.work, r.scopes, account, pointers, image, r.image.Direct); err != nil {
		return err
	}
	sources, err := c.held.nativeCreationSources(&r.effects, life.at, projections)
	if err != nil {
		return err
	}
	sources, err = r.creatorGrantResidual(w.bundle, life.at, sources)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		return ctx.Err()
	}
	return grantpolicy.RequireServiceAccountCreationGrant(ctx, w, c.actor, c.target, c.account, domain.ClusterSingletonID, sources, r.work)
}
