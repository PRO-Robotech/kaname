// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package callerorigin

import (
	"context"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
)

// BoundPrincipal verifies the binding between the request principal and
// the public listener's identity evidence. Object authorization and FGA
// subject validation remain the responsibility of the caller.
func BoundPrincipal(ctx context.Context) (operations.Principal, bool) {
	caller, present := operations.PrincipalFromContextOK(ctx)
	if !present || caller.ID == "" || caller.IsAnonymous() {
		return operations.Principal{}, false
	}
	if IsPresentedCredential(ctx) {
		return caller, true
	}
	forwarded, trusted := grpcsrv.TrustedPrincipalFromContext(ctx)
	if !trusted || caller.Type != forwarded.Type || caller.ID != forwarded.ID {
		return operations.Principal{}, false
	}
	return forwarded, true
}
