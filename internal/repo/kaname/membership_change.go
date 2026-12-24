// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// MembershipChange opens a single attempt after the writer has selected
// the recipient. The original account, command and login are bound at admission.
type MembershipChange interface {
	Begin(context.Context, InviteMutationEffects, domain.UserID, domain.AccountID) (FinishResourceChange, error)
}
