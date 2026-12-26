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
	return p.openPolicyWriterWithProtection(ctx, request, func(ctx context.Context, w *authorityWriteTx, plan *policyPlan) error {
		writes, err := p.chargePolicyEpochLock(w, plan)
		if err != nil {
			return err
		}
		// Hold the exact epochs before waiting for the legacy target row. The
		// target lock needs no policy decision, so finalize the population after it.
		if _, err := w.tx.Exec(ctx, `SELECT kaname.authority_policy_epoch_lock_for_write($1::jsonb,$2::text[])`, []byte(plan.epochs), writes); err != nil {
			return err
		}
		if err := chargeNativePolicyBudget(plan.nativeBudget, 1, 1); err != nil {
			return err
		}
		var account domain.AccountID
		targetErr := w.tx.QueryRow(ctx, `SELECT account_id FROM ONLY kaname.service_accounts WHERE id=$1 FOR UPDATE`, target).Scan(&account)
		if targetErr != nil && !errors.Is(targetErr, pgx.ErrNoRows) {
			return targetErr
		}
		if err := p.protectPolicyPlan(ctx, w, plan); err != nil {
			return err
		}
		if errors.Is(targetErr, pgx.ErrNoRows) {
			return iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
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
