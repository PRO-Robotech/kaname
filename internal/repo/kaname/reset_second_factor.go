// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"google.golang.org/protobuf/types/known/anypb"
)

// ErrSecondFactorNotEnrolled reports that the target has no active TOTP.
var ErrSecondFactorNotEnrolled = errors.New("second factor not enrolled")

// SignedSecondFactorResetWriter admits the pending operation and atomically
// applies the reset and its terminal response under the same signed profile.
type SignedSecondFactorResetWriter interface {
	CreateOperation(context.Context, operations.Operation) error
	ApplyOperation(context.Context, operations.Operation) (time.Time, *anypb.Any, error)
}
