// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
)

// AdmitResourceCreation returns a narrowly scoped attachment for the
// detached worker. It never forwards the caller's context or credentials.
func AdmitResourceCreation(ctx context.Context, repo operations.Repo, op operations.Operation) (func(context.Context) context.Context, error) {
	if r, ok := repo.(interface {
		AdmitResourceCreation(context.Context, operations.Operation) (func(context.Context) context.Context, error)
	}); ok {
		return r.AdmitResourceCreation(ctx, op)
	}
	return func(c context.Context) context.Context { return c }, repo.Create(ctx, op)
}
