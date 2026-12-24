// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/golang-jwt/jwt/v5"
)

// Standing identifies the credential confirmed by the direct reader. JWTs
// carry an issuance ID and Unix seconds. Basic carries the credential row ID.
type Standing struct {
	ClientID  string
	Issuance  string
	IssuedAt  int64
	ExpiresAt int64
	Basic     bool
}

// VerifiedStanding returns a reference for revalidation of a deferred command.
// The reference comes from the same verification as the current principal.
func VerifiedStanding(ctx context.Context, p operations.Principal) (Standing, bool) {
	evidence, ok := verifiedLoginEvidence(ctx, p)
	if !ok || evidence.standing.ClientID == "" {
		return Standing{}, false
	}
	current, ok := operations.PrincipalFromContextOK(ctx)
	if !ok || current.Type != p.Type || current.ID != p.ID {
		return Standing{}, false
	}
	if _, hasSession := callerorigin.SessionIDFrom(ctx); hasSession {
		return Standing{}, false
	}
	return evidence.standing, true
}

// The reader calls tokenStanding only for an accepted JWT classified as
// standing. This additional evidence leaves the reader's verdict intact.
func tokenStanding(p operations.Principal, claims jwt.MapClaims, jti string, now time.Time) Standing {
	subject, err := claims.GetSubject()
	if err != nil || subject != p.ID || jti == "" {
		return Standing{}
	}
	var client string
	switch p.Type {
	case string(domain.SubjectTypeUser):
		client, _ = claims[domain.ClaimUserOAuthClientID].(string)
		if domain.UserOAuthClientID(client).Validate() != nil {
			return Standing{}
		}
	case string(domain.SubjectTypeServiceAccount):
		client, _ = claims[domain.ClaimSAKeyID].(string)
		if domain.SAOAuthClientID(client).Validate() != nil {
			return Standing{}
		}
	default:
		return Standing{}
	}

	issuedAt, expiresAt := standingUnixSecond(claims["iat"]), standingUnixSecond(claims["exp"])
	if issuedAt == 0 || expiresAt <= issuedAt || issuedAt > now.Add(tokenpolicy.ClockSkew).Unix() {
		return Standing{}
	}
	return Standing{ClientID: client, Issuance: jti, IssuedAt: issuedAt, ExpiresAt: expiresAt}
}

// The signer emits integral seconds. MapClaims decodes JSON numbers as float64.
func standingUnixSecond(value any) int64 {
	number, ok := value.(float64)
	if !ok || !(number > 0 && number < 1<<53) {
		return 0
	}
	seconds := int64(number)
	if float64(seconds) != number {
		return 0
	}
	return seconds
}
