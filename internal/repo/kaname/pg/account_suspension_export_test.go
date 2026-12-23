// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// Stop at the durable boundary without a timer or a hook in the serving path.
func (c *AccountSuspensionControl) AdmitAccountAccessForTest(ctx context.Context, in domain.AccountAccessChange) (string, func() (*operations.Operation, error), error) {
	cmd, existing, err := c.admit(ctx, in)
	if err != nil {
		return "", nil, err
	}
	if existing != nil {
		return existing.ID, nil, nil
	}
	return cmd.operation.ID, func() (*operations.Operation, error) { return c.complete(ctx, cmd) }, nil
}
