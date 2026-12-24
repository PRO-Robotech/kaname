// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// ReadLogin describes the verified subject and the boundary of this read.
// An empty Account preserves ordinary grants. It never grants access by
// itself. Session, Standing and ForwardedSubject bind page continuations
// to the same login without embedding credential material in a response.
type ReadLogin struct {
	Subject          string
	Session          domain.HumanSessionID
	Account          domain.AccountID
	Standing         string
	ForwardedSubject bool
}

// ResolveReadLogin uses the evidence from operation history on the read
// snapshot. Refresh preserves the session and changes the issuance ID.
// Machine callers and internal reads have no human session to resolve.
func ResolveReadLogin(ctx context.Context, sessions OperationSessions) (ReadLogin, bool, error) {
	p := operations.PrincipalFromContext(ctx)
	subject, ok := SubjectFromPrincipal(p)
	if !ok {
		return ReadLogin{}, false, nil
	}
	scope := ReadLogin{Subject: subject}
	if p.Type != "user" {
		return scope, true, nil
	}
	resolve := ResolveOperationLogin
	if !callerorigin.IsPresentedCredential(ctx) {
		_, hasSession := callerorigin.SessionIDFrom(ctx)
		_, hasIssuance := callerorigin.CredentialIDFrom(ctx)
		_, forwarded := VerifiedPublicPrincipal(ctx)
		if !forwarded {
			return scope, !hasSession && !hasIssuance, nil
		}
		if !edgecredential.CompleteReferences(ctx) {
			return ReadLogin{}, false, nil
		}
		if !hasSession && !hasIssuance {
			// The gateway forwards a verified Basic user as a principal
			// alone. Retain the existing model checks for that wire form.
			// No session or standing credential can be inferred from it.
			scope.ForwardedSubject = true
			return scope, true, nil
		}
		if !hasSession {
			resolve = ResolveForwardedIssuance
		}
	}
	login, ok, err := resolve(ctx, sessions)
	if err != nil {
		return ReadLogin{}, false, iamerr.ErrUnavailable
	}
	if !ok {
		return ReadLogin{}, false, nil
	}
	scope.Session = login.Session
	scope.Account = login.Scope.AccountID
	if login.Session == "" {
		// A direct login already carries a signed claim or a live Basic
		// verification. For a recorded personal JWT, also honor a cutoff
		// committed between that verification and this read snapshot.
		if reader, live := sessions.(personalTokenReader); live && callerorigin.IsPresentedCredential(ctx) {
			current, known, readErr := reader.PersonalTokenLogin(ctx, domain.UserID(p.ID), login.CredentialID)
			if readErr != nil {
				return ReadLogin{}, false, iamerr.ErrUnavailable
			}
			if known && !current {
				return ReadLogin{}, false, nil
			}
		}
		scope.Standing = login.CredentialID
	}
	return scope, true, nil
}

// Allows requires a known owner even for a global login.
func (s ReadLogin) Allows(owner domain.AccountID) bool {
	return s.Subject != "" && owner != "" && (s.Account == "" || s.Account == owner)
}

// Selection intersects the selector before SQL ordering, lookahead and refill.
func (s ReadLogin) Selection(requested domain.AccountID) (domain.AccountID, bool) {
	if s.Account == "" {
		return requested, true
	}
	return s.Account, requested == "" || requested == s.Account
}
