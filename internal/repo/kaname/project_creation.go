// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// ProjectCreationWriter owns the complete native project creation transaction.
type ProjectCreationWriter interface {
	CreateProject(context.Context, domain.Project, domain.Subject) (domain.Project, error)
}
