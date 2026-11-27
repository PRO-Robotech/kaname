// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

func captureUserUnblockEffectSources(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle,
	target domain.UserID, nonce string, budget *relverdict.AdministrativeReadBudget,
) (*userUnblockHeldSources, error) {
	if tx == nil || bundle.Validate() != nil || !nativeQuestionToken(string(target)) || nonce == "" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 2, 1); err != nil {
		return nil, err
	}
	s := &userUnblockHeldSources{
		tx: tx, bundle: bundle, budget: budget, nonce: nonce, applyPort: userUnblockOwnerApply,
		target: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)},
	}
	var raw json.RawMessage
	if err := tx.QueryRow(ctx, `SELECT kaname._authority_user_unblock_effect_frame_v1($1::uuid,false),transaction_timestamp()`, nonce).
		Scan(&raw, &s.cutoff); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.scope); err != nil || s.scope.Target != target || s.cutoff.IsZero() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if s.scope.Status == domain.InviteStatusBlocked {
		return captureUserUnblockHeldSources(ctx, tx, bundle, target, nonce, budget)
	}
	if s.scope.Status != domain.InviteStatusActive {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, len(s.scope.Memberships)+len(s.scope.Accounts), 0); err != nil {
		return nil, err
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.clusters,ONLY kaname.cluster_admin_grants,ONLY kaname.service_accounts IN SHARE MODE`); err != nil {
		return nil, err
	}
	if err := holdUserUnblockNativeScope(ctx, tx, budget); err != nil {
		return nil, err
	}
	home, err := activeUnblockNewMembership(s.scope)
	if err != nil {
		return nil, err
	}
	if home == "" {
		return s, nil
	}
	if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY kaname.access_bindings,ONLY kaname.access_binding_subjects IN SHARE MODE`); err != nil {
		return nil, err
	}
	s.disclosedAccounts, err = readUserUnblockDisclosedAccounts(ctx, tx, s.target, budget)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Mirror normalization can promote an existing PENDING home row. Native
// ancestry derives from the existing key in either state; only WhoAmI's
// state-sensitive membership branch can add an account to this ACTIVE user.
func activeUnblockNewMembership(scope userUnblockPhysicalScope) (domain.AccountID, error) {
	var home domain.AccountID
	for _, member := range scope.Memberships {
		if !member.HomeSync {
			continue
		}
		if scope.Home == "" || member.Account != scope.Home ||
			(member.State != domain.MembershipStateActive && member.State != domain.MembershipStatePending) {
			return "", kaname.ErrSourceUnconfirmed
		}
		if member.State == domain.MembershipStatePending {
			if home != "" {
				return "", kaname.ErrSourceUnconfirmed
			}
			home = member.Account
		}
	}
	if home != "" {
		for _, account := range scope.Accounts {
			if account.ID == home && account.Owns {
				return "", nil
			}
		}
	}
	return home, nil
}

func (s *userUnblockHeldSources) evaluateActive(ctx context.Context, w *plannedSemanticWriteTx) error {
	at, err := s.finalDecisionAt(ctx)
	if err != nil {
		return err
	}
	if !at.Equal(w.fence.decisionAt) {
		return kaname.ErrSourceUnconfirmed
	}
	ok, err := w.SemanticRelationChecker().Check(ctx, subjectPolicyKey(w.actor), "identity_suspender", "iam_user:"+string(s.target.ID))
	if err != nil {
		return err
	}
	if !ok {
		return iamerr.ErrPermissionDenied
	}
	home, err := activeUnblockNewMembership(s.scope)
	if err != nil || home == "" {
		return err
	}
	if slices.Contains(s.disclosedAccounts, home) {
		return nil
	}
	return grantpolicy.RequireScopeAdministration(ctx, w, w.actor, domain.ScopeAnchor{Type: "account", ID: string(home)})
}
