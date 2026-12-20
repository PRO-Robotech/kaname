// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
)

// OperationSessions reads the authenticated user/session binding on primary.
// The result must be recomputed for the next request, including the next page.
type OperationSessions interface {
	OperationSession(context.Context, domain.UserID, domain.HumanSessionID, string) (domain.HumanSessionID, domain.OperationScope, bool, error)
}

type OperationLogin struct {
	Principal    operations.Principal
	Scope        domain.OperationScope
	Session      domain.HumanSessionID
	CredentialID string
}

// ResolveOperationLogin does not accept a target account. A standing
// credential is a server-issued, person- or machine-wide login, subject to
// its holder's ordinary grants. A shared machine does not identify a person.
func ResolveOperationLogin(ctx context.Context, sessions OperationSessions) (OperationLogin, bool, error) {
	var empty OperationLogin
	p, valid := authzguard.VerifiedPublicPrincipal(ctx)
	if !valid {
		return empty, false, nil
	}
	sid, _ := callerorigin.SessionIDFrom(ctx)
	credential, _ := callerorigin.CredentialIDFrom(ctx)
	if callerorigin.IsPresentedCredential(ctx) {
		switch presentedcred.VerifiedLoginKind(ctx, p) {
		case presentedcred.StandingLogin:
			if sid != "" {
				return empty, false, nil
			}
			return OperationLogin{Principal: p, Scope: domain.OperationScope{Global: true}, CredentialID: credential}, true, nil
		case presentedcred.SessionLogin:
			if credential == "" {
				return empty, false, nil
			}
		default:
			return empty, false, nil
		}
	} else if sid == "" {
		// A forwarder must have supplied the trusted session record itself.
		return empty, false, nil
	}
	if p.Type != "user" || sessions == nil {
		return empty, false, nil
	}
	id, scope, ok, err := sessions.OperationSession(ctx, domain.UserID(p.ID), domain.HumanSessionID(sid), credential)
	if err != nil || !ok || id == "" || !scope.Valid() || (sid != "" && sid != string(id)) {
		return empty, false, err
	}
	return OperationLogin{Principal: p, Scope: scope, Session: id, CredentialID: credential}, true, nil
}
