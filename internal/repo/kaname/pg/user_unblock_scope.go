// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// HeldUserUnblockScope reads only the inputs to the signed Grant decision.
// The prepared writer already holds the physical accounts and projects.
// A public reader must still filter suspended accounts. Here their rules
// must be checked too, because those rights could apply on a later resume.
func (w *userUnblockApplyReader) HeldUserUnblockScope(ctx context.Context, scope domain.ScopeAnchor) (grantpolicy.UserUnblockScope, error) {
	var empty, out grantpolicy.UserUnblockScope
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if !w.holdsUnblockDecision() || w.scopes == nil || w.held.scope.Status != domain.InviteStatusBlocked ||
		(scope.Type != "account" && scope.Type != "project") || scope.ID == "" {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := w.plan.native.requireQuestion(w.bundle, subjectPolicyKey(w.actor), "admin", scope.Type+":"+scope.ID); err != nil {
		return empty, err
	}
	if cached, ok := w.scopes[scope]; ok {
		return cached, nil
	}
	query := `SELECT a.id,a.labels,a.access_labels,''::text,'{}'::jsonb,'{}'::jsonb
		FROM ONLY kaname.accounts a WHERE a.id=$1`
	rows := 1
	if scope.Type == "project" {
		query = `SELECT a.id,a.labels,a.access_labels,p.id,p.labels,p.access_labels
			FROM ONLY kaname.projects p JOIN ONLY kaname.accounts a ON a.id=p.account_id WHERE p.id=$1`
		rows++
	}
	if err := chargeNativePolicyBudget(w.held.budget, rows, 1); err != nil {
		return empty, err
	}
	var al, aa, pl, pa []byte
	err := w.held.tx.QueryRow(ctx, query, scope.ID).Scan(&out.Account, &al, &aa, &out.Project, &pl, &pa)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err != nil {
		return empty, err
	}
	for _, field := range []struct {
		data   []byte
		labels *domain.Labels
	}{{al, &out.AccountLabels}, {aa, &out.AccountAccessLabels}, {pl, &out.ProjectLabels}, {pa, &out.ProjectAccessLabels}} {
		if *field.labels, err = unmarshalLabels(field.data); err != nil {
			return empty, err
		}
	}
	w.scopes[scope] = out
	return out, nil
}
