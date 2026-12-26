// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func TestUnblockReservationFailureIsScopedToThePreparedAttempt(t *testing.T) {
	const marker = "kaname_user_unblock_effect_busy_v1"
	for _, tc := range []struct {
		name, code, constraint string
		rollback               error
		cancelled              bool
		attempts               int
	}{
		{"exact", "55P03", marker, nil, false, 3},
		{"unrelated", "55P03", "another_reservation", nil, false, 1},
		{"untagged", "55P03", "", nil, false, 1},
		{"wrong-state", "55000", marker, nil, false, 1},
		{"rollback-failed", "55P03", marker, io.ErrUnexpectedEOF, false, 1},
		{"cancelled", "55P03", marker, nil, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cause := &pgconn.PgError{Code: tc.code, ConstraintName: tc.constraint, Message: "private database detail", Where: "LOCK TABLE ONLY kaname.users,ONLY kaname.memberships,ONLY kaname.operations,ONLY kaname.audit_outbox IN EXCLUSIVE MODE NOWAIT"}
			var calls, rollbacks int
			err := executePreparedAttempts(ctx, func(context.Context) (*preparedControlTx, error) {
				calls++
				return &preparedControlTx{rollback: func(context.Context) error {
					rollbacks++
					if tc.cancelled {
						cancel()
					}
					return tc.rollback
				}}, nil
			}, func(context.Context, *preparedControlTx) error {
				return classifyUnblockReservation(cause)
			})
			require.Error(t, err)
			require.Equal(t, tc.attempts, calls)
			require.Equal(t, calls, rollbacks)
			require.Equal(t, tc.rollback != nil, preparedCleanupFailed(err))
			require.Equal(t, tc.cancelled, errors.Is(err, context.Canceled))
			var exhausted preparedAttemptsExhausted
			require.Equal(t, tc.attempts == 3, errors.As(err, &exhausted))
			if tc.attempts == 3 {
				require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
				mapped := mapUnblockAttemptError(err, "", unblockStageEffectReservation)
				require.ErrorIs(t, mapped, iamerr.ErrAborted)
				require.Equal(t, iamerr.SerializationConflictSyncText, iamerr.StripSentinel(mapped))
				require.NotContains(t, mapped.Error(), cause.Message)
				require.ErrorIs(t, mapUnblockAttemptError(err, "", unblockStageFinalize), iamerr.ErrUnavailable)
				require.ErrorIs(t, mapUnblockAttemptError(cause, "", unblockStageEffectReservation), iamerr.ErrUnavailable)
			}
		})
	}
}
