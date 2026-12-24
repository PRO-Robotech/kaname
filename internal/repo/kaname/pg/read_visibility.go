// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const accountPageVisibilitySQL = `SELECT kaname.account_page_visibility($1::text[])`

const projectPageVisibilitySQL = `SELECT kaname.account_page_visibility(ARRAY(
    SELECT unnest($1::text[])
    UNION
    SELECT p.account_id FROM ONLY kaname.projects p WHERE p.id = ANY($2::text[])
))`

const membershipPageVisibilitySQL = `SELECT kaname.account_page_visibility(ARRAY(
    SELECT m.account_id FROM ONLY kaname.memberships m WHERE m.user_id = $1
))`

// ProjectVisibility reads the restoration revisions for one traversal on its
// page snapshot. Candidate accounts include suspended accounts so a suspension
// can narrow the current page without changing the continuation.
func (r *publicReader) ProjectVisibility(ctx context.Context, account domain.AccountID, accounts, projects []string, unrestricted bool) (string, error) {
	if account != "" {
		return pageVisibility(ctx, r.tx, accountPageVisibilitySQL, []string{string(account)})
	}
	if unrestricted {
		return pageVisibility(ctx, r.tx, accountPageVisibilitySQL, nil)
	}
	return pageVisibility(ctx, r.tx, projectPageVisibilitySQL, accounts, projects)
}

// MembershipVisibility reads the selected account or all of the caller's
// accounts, including suspended ones, on the membership page snapshot.
func (s *membershipSession) MembershipVisibility(ctx context.Context, account domain.AccountID, user domain.UserID) (string, error) {
	if account != "" {
		return pageVisibility(ctx, s.tx, accountPageVisibilitySQL, []string{string(account)})
	}
	if user == "" {
		return "", iamerr.ErrUnavailable
	}
	return pageVisibility(ctx, s.tx, membershipPageVisibilitySQL, string(user))
}

func pageVisibility(ctx context.Context, q rowQuerier, query string, args ...any) (string, error) {
	var stamp string
	if err := q.QueryRow(ctx, query, args...).Scan(&stamp); err != nil {
		return "", errors.Join(iamerr.ErrUnavailable, err)
	}
	if stamp == "" {
		return "", iamerr.ErrUnavailable
	}
	return stamp, nil
}
