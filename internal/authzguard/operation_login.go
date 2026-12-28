// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// OperationSessions reads the authenticated user/session binding on primary.
// The result must be recomputed for the next request, including the next page.
type OperationSessions = kaname.OperationSessions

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
	p, valid := VerifiedPublicPrincipal(ctx)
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
	return resolveSessionBinding(ctx, sessions, p, sid, credential)
}

// personalTokenReader is a separate, read-only proof. A miss in the
// session registry never establishes a global login. A known personal
// issuance that failed its current checks cannot be used as a session.
type personalTokenReader interface {
	PersonalTokenLogin(context.Context, domain.UserID, string) (valid, known bool, err error)
}

// ResolveForwardedIssuance binds a gateway-verified bearer to its recorded
// issuance for resource reads. Operation history still requires the explicit
// session record from a forwarder. An unknown issuance grants nothing.
func ResolveForwardedIssuance(ctx context.Context, sessions OperationSessions) (OperationLogin, bool, error) {
	p, valid := VerifiedPublicPrincipal(ctx)
	credential, present := callerorigin.CredentialIDFrom(ctx)
	if !valid || p.Type != "user" || !present || credential == "" || callerorigin.IsPresentedCredential(ctx) {
		return OperationLogin{}, false, nil
	}
	sid, _ := callerorigin.SessionIDFrom(ctx)
	if reader, ok := sessions.(personalTokenReader); ok && sid == "" {
		current, known, err := reader.PersonalTokenLogin(ctx, domain.UserID(p.ID), credential)
		if err != nil || (known && !current) {
			return OperationLogin{}, false, err
		}
		if known && current {
			return OperationLogin{Principal: p, Scope: domain.OperationScope{Global: true}, CredentialID: credential}, true, nil
		}
	}
	return resolveSessionBinding(ctx, sessions, p, sid, credential)
}

func resolveSessionBinding(ctx context.Context, sessions OperationSessions, p operations.Principal, sid, credential string) (OperationLogin, bool, error) {
	var empty OperationLogin
	if p.Type != "user" || sessions == nil {
		return empty, false, nil
	}
	id, scope, ok, err := sessions.OperationSession(ctx, domain.UserID(p.ID), domain.HumanSessionID(sid), credential)
	if err != nil || !ok || id == "" || !scope.Valid() || (sid != "" && sid != string(id)) {
		return empty, false, err
	}
	return OperationLogin{Principal: p, Scope: scope, Session: id, CredentialID: credential}, true, nil
}
