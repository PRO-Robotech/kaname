// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// A login boundary can only narrow the grants evaluated by Get and List.
// The subject and the login are server facts. The requested account is
// separately retained in the page view, even when it matches the login.
type projectReadScope struct {
	subject          string
	session          domain.HumanSessionID
	account          domain.AccountID
	standing         string
	forwardedSubject bool
}

// Resolve a human session on the page snapshot, using the same evidence as
// operation history. The session survives refresh, the issuance ID does not.
// Machine callers and internal reads have no human session to resolve.
func resolveProjectRead(ctx context.Context, view shared.ResourceRead) (projectReadScope, bool, error) {
	p := operations.PrincipalFromContext(ctx)
	subject, ok := authzguard.SubjectFromPrincipal(p)
	if !ok {
		return projectReadScope{}, false, nil
	}
	scope := projectReadScope{subject: subject}
	if p.Type != "user" {
		return scope, true, nil
	}
	resolve := authzguard.ResolveOperationLogin
	if !callerorigin.IsPresentedCredential(ctx) {
		_, hasSession := callerorigin.SessionIDFrom(ctx)
		_, hasIssuance := callerorigin.CredentialIDFrom(ctx)
		_, forwarded := authzguard.VerifiedPublicPrincipal(ctx)
		if !forwarded {
			return scope, !hasSession && !hasIssuance, nil
		}
		if !edgecredential.CompleteReferences(ctx) {
			return projectReadScope{}, false, nil
		}
		if !hasSession && !hasIssuance {
			// The gateway forwards a verified Basic user as a principal
			// alone. Retain the existing model checks for that wire form.
			// No session or standing credential can be inferred from it.
			scope.forwardedSubject = true
			return scope, true, nil
		}
		if !hasSession {
			resolve = authzguard.ResolveForwardedIssuance
		}
	}
	login, ok, err := resolve(ctx, view.OperationSessions())
	if err != nil {
		return projectReadScope{}, false, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !ok {
		return projectReadScope{}, false, nil
	}
	scope.session = login.Session
	scope.account = login.Scope.AccountID
	if login.Session == "" {
		scope.standing = login.CredentialID
	}
	return scope, true, nil
}

func (s projectReadScope) allows(owner domain.AccountID) bool {
	return owner != "" && (s.account == "" || s.account == owner)
}

// Intersect the selector before SQL ordering, lookahead and refill.
func (s projectReadScope) selection(requested domain.AccountID) (domain.AccountID, bool) {
	if s.account == "" {
		return requested, true
	}
	return s.account, requested == "" || requested == s.account
}
