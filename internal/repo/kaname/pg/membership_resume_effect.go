// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// grantSources compares the returning rights of the held membership.
// This helper cannot open a writer or advance its final decision clock.
func (h *membershipResumeHeldSources) grantSources(ctx context.Context, w *semanticAuthorityWriteTx,
	pair grantsource.MembershipResumePair, at time.Time, work *granteffect.ProofBudget, expected restoreRegistrationOwners,
) (grantpolicy.MembershipResumeGrantSources, error) {
	var empty grantpolicy.MembershipResumeGrantSources
	if h == nil || h.sources == nil || h.tx == nil || h.budget == nil || w == nil || w.authorityWriteTx == nil || w.writeTx == nil ||
		w.closed || w.tx != h.tx || w.producerBudget != h.budget || w.fence.mode != kaname.AuthorityFenceGlobal ||
		!at.Equal(w.fence.decisionAt) || w.bundle.Validate() != nil || pair != h.sources.population.Pair || work == nil {
		return empty, kaname.ErrSourceUnconfirmed
	}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	reader := &serviceAccountRestoreReader{readTx: readTx{tx: w.tx}, budget: h.budget}
	owners, err := readRestoreRegistrationOwners(ctx, w.tx, w.bundle, target, h.budget, w.canonicalCoverage)
	if err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(expected, owners) {
		return empty, kaname.ErrAuthorityClassificationChanged
	}
	verified := *h.sources
	verified.structural = maps.Clone(verified.structural)
	for _, owner := range owners {
		r := owner.Receipt
		verified.structural[restoreStandingFact{r.ObjectType, r.ObjectID, r.Relation, "user:" + string(pair.UserID)}] = true
	}
	checked := *h
	checked.sources = &verified
	sources, err := checked.sourcesAt(at)
	if err != nil {
		return empty, err
	}
	review := membershipResumeEffectReview{
		writer: w, reader: reader, work: work, target: target, standing: make(map[restoreStandingFact]bool),
		out: grantpolicy.MembershipResumeGrantSources{Pair: pair, AccountOwner: h.sources.accountOwner, DecisionAt: at},
	}
	for _, fact := range verified.standing {
		review.standing[fact] = true
	}
	if err = review.collect(ctx, sources, owners); err != nil {
		return empty, err
	}
	if !review.hasReturningPaths() {
		return review.out, ctx.Err()
	}
	if err = review.readIndependentSources(ctx); err != nil {
		return empty, err
	}
	if err = review.checkReturningPaths(ctx); err != nil {
		return empty, err
	}
	return review.out, ctx.Err()
}

type membershipResumeEffectPath struct {
	binding      *grantpolicy.MembershipResumeBindingGrant
	direct       *grantpolicy.MembershipResumeDirectGrant
	folded       *grantpolicy.MembershipResumeFoldedGrant
	physical     *serviceAccountMaterializedSource
	account      domain.AccountID
	groupAccount domain.AccountID
	expiresAt    *time.Time
	returns      bool
}

type membershipResumeEffectReview struct {
	writer      *semanticAuthorityWriteTx
	reader      *serviceAccountRestoreReader
	work        *granteffect.ProofBudget
	target      domain.Subject
	standing    map[restoreStandingFact]bool
	out         grantpolicy.MembershipResumeGrantSources
	paths       []membershipResumeEffectPath
	independent []membershipResumeEffectSet
	uncertain   []membershipResumeEffectSet
	projections map[domain.RoleID]restoreRoleProjection
	effectBytes int
}

// Both independent live paths and restored paths must still pass every other
// group/target account restriction. An absent account coordinate denotes an
// independently confirmed platform/global path.
type membershipResumeAccessGate struct{ before, after bool }

func membershipResumePathGate(a, g membershipResumeAccessGate) membershipResumeAccessGate {
	return membershipResumeAccessGate{a.before && g.before, a.after && g.after}
}

func (r *membershipResumeEffectReview) collect(ctx context.Context, in *membershipResumeDecisionSources, owners restoreRegistrationOwners) error {
	type carrierKey struct {
		id      domain.AccessBindingID
		speaker string
	}
	carriers := make(map[carrierKey]grantsource.MembershipResumeBinding, len(in.population.Bindings))
	for _, carrier := range in.population.Bindings {
		b := carrier.Binding
		key := carrierKey{b.ID, domain.FGASubjectRef(string(carrier.Recipient.Type), string(carrier.Recipient.ID))}
		carriers[key] = carrier
		r.paths = append(r.paths, membershipResumeEffectPath{
			binding: &grantpolicy.MembershipResumeBindingGrant{Source: carrier, EffectOwner: carrier.AnchorAccount},
			account: carrier.AnchorAccount, groupAccount: carrier.CarrierAccount, expiresAt: b.ExpiresAt,
		})
	}
	objects, err := readMembershipResumeFactScopes(ctx, r.writer, in.folded)
	if err != nil {
		return err
	}
	for i, row := range in.folded {
		carrier, ok := carriers[carrierKey{row.binding, row.subject}]
		if !ok || carrier.Binding.Status != domain.AccessBindingStatusActive {
			return kaname.ErrSourceUnconfirmed
		}
		object := objects[i]
		if !object.Active {
			continue
		}
		direct := grantpolicy.MembershipResumeDirectGrant{
			Source: granteffect.Direct{SourceID: string(row.binding), ObjectType: row.objectType, ObjectID: row.objectID,
				Relation: row.relation, Recipient: carrier.Recipient},
			Scope: carrier.Anchor, EffectOwner: object.AccountID, ExpiresAt: carrier.Binding.ExpiresAt,
		}
		r.paths = append(r.paths, membershipResumeEffectPath{
			folded:   &grantpolicy.MembershipResumeFoldedGrant{MembershipResumeDirectGrant: direct, Carrier: carrier},
			physical: &row, account: membershipResumeFoldedAccount(row.objectType, object.AccountID, carrier.AnchorAccount),
			groupAccount: carrier.CarrierAccount, expiresAt: direct.ExpiresAt,
		})
	}
	for _, owner := range owners {
		receipt := owner.Receipt
		if len(receipt.Scopes) != 1 || receipt.ConditionName != "" || receipt.ConditionParameters != "" {
			return fmt.Errorf("%w: membership resume registration owner scope or condition", kaname.ErrSourceUnconfirmed)
		}
		registered := receipt.Scopes[0]
		account := domain.AccountID(registered.AccountID)
		if !domain.IsAccountID(string(account)) {
			return kaname.ErrSourceUnconfirmed
		}
		anchor := domain.ScopeAnchor{Type: "account", ID: registered.AccountID}
		if registered.ProjectID != "" {
			anchor = domain.ScopeAnchor{Type: "project", ID: registered.ProjectID}
		}
		r.paths = append(r.paths, membershipResumeEffectPath{account: account,
			direct: &grantpolicy.MembershipResumeDirectGrant{Scope: anchor, EffectOwner: account,
				Source: granteffect.Direct{SourceID: receipt.Kind + ":" + receipt.Module + ":" + receipt.ObjectType + ":" + receipt.ObjectID,
					ObjectType: receipt.ObjectType, ObjectID: receipt.ObjectID, Relation: receipt.Relation, Recipient: r.target}},
		})
	}
	accounts := make(map[domain.AccountID]bool)
	for _, row := range r.paths {
		accounts[row.account], accounts[row.groupAccount] = true, true
	}
	gates, err := readMembershipResumeEffectGates(ctx, r.writer, r.out.Pair, accounts)
	if err != nil {
		return err
	}
	r.applyGates(gates)
	return ctx.Err()
}

func (r *membershipResumeEffectReview) applyGates(gates map[domain.AccountID]membershipResumeAccessGate) {
	r.paths = slices.DeleteFunc(r.paths, func(row membershipResumeEffectPath) bool {
		gate := membershipResumePathGate(gates[row.account], gates[row.groupAccount])
		// Pending rows can become a returning capability but do not cover OLD.
		return !gate.after || (gate.before && row.binding != nil && row.binding.Source.Binding.Status == domain.AccessBindingStatusPending)
	})
	for i := range r.paths {
		row := &r.paths[i]
		row.returns = !membershipResumePathGate(gates[row.account], gates[row.groupAccount]).before
	}
}

func readMembershipResumeFactScopes(ctx context.Context, w *semanticAuthorityWriteTx, facts []serviceAccountMaterializedSource) ([]membershipResumeFactScope, error) {
	var out []membershipResumeFactScope
	for page := range slices.Chunk(facts, kaname.MaxCanonicalSourcePage) {
		if err := chargeNativePolicyBudget(w.producerBudget, len(page), 1); err != nil {
			return nil, err
		}
		types, ids := make([]string, len(page)), make([]string, len(page))
		for i, row := range page {
			types[i], ids[i] = row.objectType, row.objectID
		}
		rows, err := w.tx.Query(ctx, `SELECT active,account_id,global FROM kaname.membership_access_fact_scopes($1,$2)`, types, ids)
		if err != nil {
			return nil, err
		}
		scopes, err := collectMembershipResumeFactScopes(rows)
		if err != nil {
			return nil, err
		}
		if len(scopes) != len(page) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		out = append(out, scopes...)
	}
	return out, ctx.Err()
}

func readMembershipResumeEffectGates(ctx context.Context, w *semanticAuthorityWriteTx, pair grantsource.MembershipResumePair,
	accounts map[domain.AccountID]bool,
) (map[domain.AccountID]membershipResumeAccessGate, error) {
	gates := map[domain.AccountID]membershipResumeAccessGate{"": {true, true}}
	ids := make([]domain.AccountID, 0, len(accounts))
	for id := range accounts {
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return gates, nil
	}
	if err := chargeNativePolicyBudget(w.producerBudget, len(ids), 1); err != nil {
		return nil, err
	}
	rows, err := w.tx.Query(ctx, `SELECT wanted.id, account.id IS NOT NULL,
   active.account_id IS NOT NULL, kaname.membership_access_allowed(wanted.id,$2)
 FROM unnest($1::text[]) wanted(id)
 LEFT JOIN ONLY kaname.accounts account ON account.id=wanted.id
 LEFT JOIN kaname.active_account_ids active ON active.account_id=wanted.id`, ids, pair.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id domain.AccountID
		var exists, active, allowed bool
		if err := rows.Scan(&id, &exists, &active, &allowed); err != nil {
			return nil, err
		}
		if !exists || (id == pair.AccountID && (!active || allowed)) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		gates[id] = membershipResumeAccessGate{active && allowed, active && (allowed || id == pair.AccountID)}
	}
	if rows.Err() != nil || len(gates) != len(ids)+1 {
		return nil, fmt.Errorf("%w: membership resume effect accounts: %v", kaname.ErrSourceUnconfirmed, rows.Err())
	}
	return gates, nil
}

func (r *membershipResumeEffectReview) hasReturningPaths() bool {
	return slices.ContainsFunc(r.paths, func(p membershipResumeEffectPath) bool { return p.returns })
}
