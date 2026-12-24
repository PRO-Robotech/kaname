// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"google.golang.org/protobuf/types/known/anypb"
)

// ProjectChange is bound to one admitted operation. Open it for each
// writer attempt before any effects, then finish it inside that attempt.
type ProjectChange func(context.Context, Writer, domain.ProjectID, domain.AccountID) (FinishProjectChange, error)
type FinishProjectChange = FinishResourceChange

// ResourceChange binds a writer attempt to one canonical target and owner.
// Finish saves the typed result before that same writer commits its effects.
type ResourceChange func(context.Context, Writer, domain.ResourceRef, domain.AccountID) (FinishResourceChange, error)
type FinishResourceChange func(context.Context, *anypb.Any) error
