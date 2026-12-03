// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
)

func ProbeUserUnblockGen1PreparationForTest(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle,
	target domain.UserID, request string) (domain.InviteStatus, error) {
	p, err := newUserUnblockGen1Preparation(ctx, primary, seat, bundle)
	if err != nil {
		return "", err
	}
	return p.checkMethod(ctx, target, request)
}

func ProbeUserUnblockGen1HeldScopeForTest(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle,
	target domain.UserID, request string) (userUnblockGen1HeldScope, error) {
	var held userUnblockGen1HeldScope
	p, err := newUserUnblockGen1Preparation(ctx, primary, seat, bundle)
	if err != nil {
		return held, err
	}
	_, err = p.checkMethodWithScope(ctx, target, request, &held)
	if err != nil {
		return userUnblockGen1HeldScope{}, err
	}
	return held, nil
}
