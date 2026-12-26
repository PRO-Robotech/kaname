// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// SelectorVerbsClaim identifies one attempt to apply a pending role projection.
type SelectorVerbsClaim struct {
	RoleID     domain.RoleID
	Generation string
	Token      string
}

var ErrSelectorVerbsClaimLost = errors.New("selector verbs work is no longer owned by this attempt")

type selectorVerbsClaimKey struct{}

func WithSelectorVerbsClaim(ctx context.Context, claim SelectorVerbsClaim) context.Context {
	return context.WithValue(ctx, selectorVerbsClaimKey{}, claim)
}

func SelectorVerbsClaimFromContext(ctx context.Context) (SelectorVerbsClaim, bool) {
	claim, ok := ctx.Value(selectorVerbsClaimKey{}).(SelectorVerbsClaim)
	return claim, ok
}
