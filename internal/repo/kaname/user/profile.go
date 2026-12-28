// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"

	"github.com/PRO-Robotech/corelib/filter"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// ProfileReader resolves a profile and list candidates through real membership
// rows in active accounts. Its results are used within the caller's read snapshot.
type ProfileReader interface {
	MembershipProfileAccount(context.Context, domain.MembershipID) (domain.AccountID, error)
	ProfileByMembershipID(context.Context, domain.MembershipID) (domain.User, error)
	MembershipProfileIDs(context.Context, domain.AccountID, []domain.UserID) (map[domain.UserID]domain.MembershipID, error)
}

// ParseProfileFilter accepts the fields exposed by the account-scoped list.
// The core grammar checks field names before parsing an operator or value.
func ParseProfileFilter(expr string) (*filter.FilterAST, error) {
	ast, err := filter.Parse(expr, []string{"email", "invite_status", "search"})
	if err != nil {
		return nil, iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err)
	}
	return ast, nil
}
