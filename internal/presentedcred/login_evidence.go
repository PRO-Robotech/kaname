// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

type loginEvidenceKey struct{}

type loginEvidence struct {
	principalType, principalID, credentialID string
	kind                                     LoginKind
	standing                                 Standing
}

// LoginKind distinguishes verified service credentials from human OAuth
// logins. A missing or contradictory proof must not imply a global login.
type LoginKind uint8

const (
	UnconfirmedLogin LoginKind = iota
	SessionLogin
	StandingLogin
)

func tokenLoginKind(p operations.Principal, claims map[string]any) LoginKind {
	user, hasUser := claims[domain.ClaimUserOAuthClientID]
	sa, hasSA := claims[domain.ClaimSAKeyID]
	if hasUser && hasSA {
		return UnconfirmedLogin
	}
	if hasUser {
		if id, ok := user.(string); ok && id != "" && p.Type == "user" {
			return StandingLogin
		}
		return UnconfirmedLogin
	}
	if hasSA {
		if id, ok := sa.(string); ok && id != "" && p.Type == "service_account" {
			return StandingLogin
		}
		return UnconfirmedLogin
	}
	if p.Type == "user" {
		return SessionLogin
	}
	return UnconfirmedLogin
}

func withLoginEvidence(ctx context.Context, v verified) context.Context {
	return context.WithValue(ctx, loginEvidenceKey{}, loginEvidence{
		principalType: v.principal.Type, principalID: v.principal.ID, credentialID: v.credentialID,
		kind: v.login, standing: v.standing,
	})
}

func verifiedLoginEvidence(ctx context.Context, p operations.Principal) (loginEvidence, bool) {
	evidence, ok := ctx.Value(loginEvidenceKey{}).(loginEvidence)
	id, present := callerorigin.CredentialIDFrom(ctx)
	if !ok || !present || id == "" || id != evidence.credentialID || !callerorigin.IsPresentedCredential(ctx) || p.Type != evidence.principalType || p.ID != evidence.principalID {
		return loginEvidence{}, false
	}
	return evidence, true
}

// VerifiedLoginKind uses only the result of the same successful verification.
// Neither a principal alone nor a client-supplied header establishes a mode.
func VerifiedLoginKind(ctx context.Context, p operations.Principal) LoginKind {
	evidence, ok := verifiedLoginEvidence(ctx, p)
	if !ok {
		return UnconfirmedLogin
	}
	return evidence.kind
}
