// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
)

var _ user.ProfileReader = (*userReader)(nil)

const userProfileColumns = `users.id, users.email, users.display_name, users.invite_status, users.created_at`

func scanUserProfile(row scanner) (domain.User, error) {
	var profile domain.User
	err := row.Scan(&profile.ID, &profile.Email, &profile.DisplayName, &profile.InviteStatus, &profile.CreatedAt)
	return profile, err
}

func (r *userReader) MembershipProfileAccount(ctx context.Context, id domain.MembershipID) (domain.AccountID, error) {
	const q = `SELECT m.account_id
	  FROM kaname.memberships m
	  JOIN kaname.active_account_ids a ON a.account_id = m.account_id
	 WHERE m.id = $1`
	var owner domain.AccountID
	err := r.tx.QueryRow(ctx, q, id).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", iamerr.ErrNotFound
	}
	if err != nil {
		return "", mapErr(err, "", "")
	}
	return owner, nil
}

func (r *userReader) ProfileByMembershipID(ctx context.Context, id domain.MembershipID) (domain.User, error) {
	const q = `SELECT ` + userProfileColumns + `
	  FROM kaname.memberships m
	  JOIN kaname.active_account_ids a ON a.account_id = m.account_id
	  JOIN kaname.users ON users.id = m.user_id
	 WHERE m.id = $1`
	profile, err := scanUserProfile(r.tx.QueryRow(ctx, q, string(id)))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.User{}, iamerr.ErrNotFound
	}
	if err != nil {
		return domain.User{}, mapErr(err, "", "")
	}
	return profile, nil
}

func (r *userReader) MembershipProfileIDs(ctx context.Context, accountID domain.AccountID, ids []domain.UserID) (map[domain.UserID]domain.MembershipID, error) {
	const q = `SELECT m.user_id, m.id
	  FROM kaname.memberships m
	  JOIN kaname.active_account_ids a ON a.account_id = m.account_id
	 WHERE m.account_id = $1 AND m.user_id = ANY($2)`
	rows, err := r.tx.Query(ctx, q, string(accountID), ids)
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	defer rows.Close()
	out := make(map[domain.UserID]domain.MembershipID, len(ids))
	for rows.Next() {
		var userID domain.UserID
		var membershipID domain.MembershipID
		if err := rows.Scan(&userID, &membershipID); err != nil {
			return nil, mapErr(err, "", "")
		}
		out[userID] = membershipID
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "", "")
	}
	return out, nil
}
