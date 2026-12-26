// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// RegistrationCandidate is the prospective identity selected by the password
// registration ceremony. The writer checks the address again in PostgreSQL.
type RegistrationCandidate struct {
	UserID     domain.UserID
	Email      domain.Email
	ExternalID domain.ExternalSubject
}

type registrationCandidateKey struct{}

func WithRegistrationCandidate(ctx context.Context, candidate RegistrationCandidate) context.Context {
	return context.WithValue(ctx, registrationCandidateKey{}, candidate)
}

func RegistrationCandidateFromContext(ctx context.Context) (RegistrationCandidate, bool) {
	candidate, ok := ctx.Value(registrationCandidateKey{}).(RegistrationCandidate)
	return candidate, ok
}
