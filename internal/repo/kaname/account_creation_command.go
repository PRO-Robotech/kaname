// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// AccountCreationCommand owns the signed transaction and the bootstrap saga.
type AccountCreationCommand interface {
	CreateAccount(context.Context, AccountCreateAuthority, domain.Subject) (domain.Account, error)
}
