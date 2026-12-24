// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package subscriptionjournal

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// ResolveLogin verifies the subscriber on the snapshot used for the current
// open, project recheck, or event. A forwarded session uses its server SID.
func ResolveLogin(ctx context.Context, subject string, sessions authzguard.OperationSessions) (authzguard.ReadLogin, error) {
	if !callerorigin.IsPresentedCredential(ctx) {
		_, hasSession := callerorigin.SessionIDFrom(ctx)
		_, hasIssuance := callerorigin.CredentialIDFrom(ctx)
		if !hasSession && hasIssuance {
			return authzguard.ReadLogin{}, iamerr.ErrPermissionDenied
		}
	}
	login, ok, err := authzguard.ResolveReadLogin(ctx, sessions)
	if err != nil {
		return authzguard.ReadLogin{}, err
	}
	if !ok || login.Subject != subject {
		return authzguard.ReadLogin{}, iamerr.ErrPermissionDenied
	}
	// A session's scope can still identify its account during a suspension
	// for the separate status and recovery path. A stream has no such path.
	if login.Account != "" {
		reader, ok := sessions.(interface {
			SubscriptionAccountActive(context.Context, domain.AccountID) (bool, error)
		})
		if !ok {
			return authzguard.ReadLogin{}, iamerr.ErrUnavailable
		}
		active, err := reader.SubscriptionAccountActive(ctx, login.Account)
		if err != nil {
			return authzguard.ReadLogin{}, iamerr.ErrUnavailable
		}
		if !active {
			return authzguard.ReadLogin{}, iamerr.ErrPermissionDenied
		}
	}
	return login, nil
}
