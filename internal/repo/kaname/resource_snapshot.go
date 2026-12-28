// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// OperationSessions resolves an authenticated user's login and account
// binding. A page reader must use the binding from its own snapshot.
type OperationSessions interface {
	OperationSession(context.Context, domain.UserID, domain.HumanSessionID, string) (domain.HumanSessionID, domain.OperationScope, bool, error)
}

// ResourceSnapshot judges permissions using exactly the state used to read
// the resource page, including its cursor and any secondary lookups.
type ResourceSnapshot interface {
	Reader
	clients.RelationStore
	clients.RelationQueries
}

// PrincipalSnapshot binds the target, owner, authority and every page of
// effective principals to the same primary snapshot.
type PrincipalSnapshot interface {
	Reader
	clients.RelationStore
	ListUsers(context.Context, string, string, string, []string) ([]string, bool, error)
}
