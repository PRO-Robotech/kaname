// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

// Keep owned accounts in ScopedAccounts for candidate selection. Public
// Project.List must judge them through the same admitted form as Get.
func (r *publicReader) Visibility() visibility.ReaderIface {
	return publicCandidates{r.readTx.Visibility()}
}

type publicCandidates struct{ visibility.ReaderIface }

func (r publicCandidates) ScopeOf(ctx context.Context, subject visibility.Subject) (visibility.Scope, error) {
	scope, err := r.ReaderIface.ScopeOf(ctx, subject)
	scope.OwnedAccounts = nil
	return scope, err
}

// Project.List guarantees the current account owner access to the projects
// even before relation materialization. Share that exact read with point,
// batch and inverse queries. This adapter is installed only on public read
// snapshots. It never grants a tier, a write or authority over a child.
type projectReadForm struct {
	authzcascade.VerdictForm
	tx pgx.Tx
}

// Resolve the same live target used by the public gate. A missing account,
// generation, person or admission cannot establish ownership.
const projectReadOwners = `SELECT p.id, a.owner_user_id
 FROM (SELECT DISTINCT unnest($1::text[]) AS id) p
 CROSS JOIN LATERAL kaname.operation_live_target('iam.project',p.id) t
 JOIN kaname.active_account_ids live ON live.account_id=t.account_id
 JOIN ONLY kaname.accounts a ON a.id=t.account_id
 JOIN ONLY kaname.users u ON u.id=a.owner_user_id AND u.invite_status='ACTIVE'
 WHERE t.generation IS NOT NULL AND p.id NOT IN ('','*')
   AND kaname.membership_access_allowed(a.id,a.owner_user_id)`

func (r projectReadForm) Allowed(ctx context.Context, subject, kind, id, relation string, cond map[string]any) (bool, error) {
	if kind == "project" && relation == "v_get" {
		owned, err := r.owned(ctx, subject, []string{id})
		if err != nil {
			return false, err
		}
		if owned[id] {
			return true, nil
		}
	}
	return r.VerdictForm.Allowed(ctx, subject, kind, id, relation, cond)
}

func (r projectReadForm) AllowedMany(ctx context.Context, subject, kind string, ids []string, relation string, cond map[string]any) ([]bool, error) {
	if kind != "project" || relation != "v_get" {
		return r.VerdictForm.AllowedMany(ctx, subject, kind, ids, relation, cond)
	}
	// A pending label projection for a separate grant must not suppress
	// independent ownership. Only ask about the remaining positions.
	owned, err := r.owned(ctx, subject, ids)
	if err != nil {
		return nil, err
	}
	if len(owned) == 0 {
		out, err := r.VerdictForm.AllowedMany(ctx, subject, kind, ids, relation, cond)
		if err == nil && len(out) != len(ids) {
			return nil, iamerr.ErrUnavailable
		}
		return out, err
	}
	out := make([]bool, len(ids))
	var pending []string
	var positions []int
	for i, id := range ids {
		if owned[id] {
			out[i] = true
		} else {
			pending = append(pending, id)
			positions = append(positions, i)
		}
	}
	if len(pending) == 0 {
		return out, nil
	}
	rest, err := r.VerdictForm.AllowedMany(ctx, subject, kind, pending, relation, cond)
	if err != nil {
		return nil, err
	}
	if len(rest) != len(positions) {
		return nil, iamerr.ErrUnavailable
	}
	for i, pos := range positions {
		out[pos] = rest[i]
	}
	return out, nil
}

// WrapAdmitted has already confirmed this person's mark on the same
// transaction. Batch results are projected back into the original order.
func (r projectReadForm) owned(ctx context.Context, subject string, ids []string) (map[string]bool, error) {
	user, human := strings.CutPrefix(subject, "user:")
	if !human || user == "" || len(ids) == 0 {
		return nil, nil
	}
	rows, err := r.tx.Query(ctx, "SELECT id FROM ("+projectReadOwners+") owners WHERE owner_user_id=$2", ids, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owned := make(map[string]bool)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		owned[id] = true
	}
	return owned, rows.Err()
}

func (r projectReadForm) readOwner(ctx context.Context, id string) (string, error) {
	var user string
	err := r.tx.QueryRow(ctx, "SELECT owner_user_id FROM ("+projectReadOwners+") owners", []string{id}).Scan(&user)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	marks, err := personmarks.Read(ctx, r.tx, []string{user})
	if err != nil || !marks[user] {
		return "", err
	}
	return "user:" + user, nil
}

func (r projectReadForm) SubjectsPage(ctx context.Context, kind, id, relation, after string, limit int) ([]string, string, error) {
	page, next, err := r.VerdictForm.SubjectsPage(ctx, kind, id, relation, after, limit)
	if err != nil || kind != "project" || relation != "v_get" {
		return page, next, err
	}
	owner, err := r.readOwner(ctx, id)
	if err != nil || owner == "" || slices.Contains(page, owner) {
		return page, next, err
	}
	if limit <= 0 {
		limit = relverdict.DefaultPageSize
	}
	// Use PostgreSQL's subject ordering for both the page and its cursor.
	// If the original page was full, a displaced item is read on the next one.
	const mergePage = `SELECT ARRAY(SELECT s FROM unnest($1::text[]) AS u(s) WHERE s>$2 ORDER BY s)`
	err = r.tx.QueryRow(ctx, mergePage, append(page, owner), after).Scan(&page)
	if err != nil {
		return nil, "", err
	}
	if len(page) > limit {
		page = page[:limit]
		next = page[limit-1]
	}
	return page, next, nil
}

func (r projectReadForm) Sources(ctx context.Context, kind, id, relation string) ([]string, error) {
	sources, err := r.VerdictForm.Sources(ctx, kind, id, relation)
	if err != nil || kind != "project" || relation != "v_get" {
		return sources, err
	}
	owner, err := r.readOwner(ctx, id)
	if err != nil {
		return nil, err
	}
	if owner != "" && !slices.Contains(sources, owner) {
		sources = append(sources, owner)
	}
	return sources, nil
}
