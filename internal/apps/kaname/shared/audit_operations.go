// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// AuditAuthority runs after resolving the login and target, on the same
// primary snapshot as the operation page. The caller supplies the RPC's
// own authority check and the server's method name, never a request field.
type AuditAuthority func(context.Context, kaname.Repository, clients.RelationStore) error

type AuditOperations interface {
	AuditOperationsPage(context.Context, string, operations.ListFilter, AuditAuthority) ([]operations.Operation, string, error)
}
