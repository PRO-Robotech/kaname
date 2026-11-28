// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// GroupCreationWriter executes the typed creator's Grant check and exact
// native mutation in the same transaction.
type GroupCreationWriter interface {
	CreateGroup(context.Context, domain.Group, domain.Subject) (domain.Group, error)
}
