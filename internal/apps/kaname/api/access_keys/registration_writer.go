// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_keys

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

var (
	ErrRegistrationChallengeConsumed = errors.New("access key registration challenge was consumed")
	ErrRegistrationChallengeExpired  = errors.New("access key registration challenge expired")
	ErrRegistrationSessionStale      = errors.New("access key registration session is stale")
)

// RegistrationCommand is the outcome of an already verified WebAuthn
// ceremony. Its challenge observation and authenticated actor are checked
// again in the same transaction that persists the key.
type RegistrationCommand struct {
	Actor     domain.UserID
	Key       domain.AccessKey
	Account   domain.AccountID
	Challenge domain.AccessKeyChallenge
	Freshness time.Duration
}

// ProtectedRegistrationWriter commits the challenge, key, quota and audit.
type ProtectedRegistrationWriter interface {
	RegisterAccessKey(context.Context, RegistrationCommand) (domain.AccessKey, error)
}
