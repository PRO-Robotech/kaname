// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// ServiceAccountDeleteWriter opens the Gen1 policy transaction for this target.
// The existing use case performs the deletion and its audit and reconcile writes.
func (p *GrantPolicyWriters) ServiceAccountDeleteWriter(ctx context.Context, id domain.ServiceAccountID, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if p == nil || p.repo == nil || p.repo.fullContract != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if actor != grantpolicy.Actor(ctx) {
		return nil, iamerr.ErrUnauthenticated
	}
	const objectType = "iam_service_account"
	const permission = "v_delete"
	target := string(id)
	questions := newNativePolicyQuestions()
	if err := questions.add(actor, permission, objectType, target); err != nil {
		return nil, err
	}
	request := policyWriteRequest{
		actor:            actor,
		kind:             kaname.AuthorityResource,
		owners:           []kaname.AuthorityOwnerRef{{Kind: "service_account", ID: target}},
		mutationSubjects: []domain.Subject{{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)}},
		nativeQuestions:  questions,
	}
	return p.openPolicyWriterWithFinalCheck(ctx, request, func(ctx context.Context, w *authorityWriteTx, plan *policyPlan) error {
		if err := chargeNativePolicyBudget(plan.nativeBudget, 1, 1); err != nil {
			return err
		}
		var account domain.AccountID
		err := w.tx.QueryRow(ctx, `SELECT account_id FROM ONLY kaname.service_accounts WHERE id=$1 FOR UPDATE`, target).Scan(&account)
		if errors.Is(err, pgx.ErrNoRows) {
			return iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
		}
		if err != nil {
			return err
		}
		// Refresh the protected decision after waiting for the target row.
		if err := p.protectPolicyPlan(ctx, w, plan); err != nil {
			return err
		}
		semantic := newSemanticAuthorityWriter(w, p.bundle)
		cost, err := semantic.AdmitSourceActor(ctx, actor)
		if err != nil {
			return err
		}
		if err := chargeNativePolicyBudget(plan.nativeBudget, cost.Rows, cost.Reads); err != nil {
			return err
		}
		if err := w.requireActiveEffect(ctx, account, plan.nativeBudget); err != nil {
			return err
		}
		allowed, err := semantic.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), permission, objectType+":"+target)
		if err != nil {
			return err
		}
		if !allowed {
			return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Service account deletion authority denied")
		}
		return ctx.Err()
	})
}

var _ kaname.ServiceAccountDeleteWriterFactory = (*GrantPolicyWriters)(nil)
