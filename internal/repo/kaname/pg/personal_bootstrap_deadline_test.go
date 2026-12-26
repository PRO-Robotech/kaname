// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestPersonalBootstrapDeadlineRequiresClockAndRollback(t *testing.T) {
	ctx := t.Context()
	decision := time.Unix(100, 0)
	clock := &pgconn.PgError{Code: "42501", Message: "personal invitation expired"}
	var store RegistrationStore
	for _, branch := range []string{"verification", "recovery"} {
		t.Run(branch, func(t *testing.T) {
			attempt := personalBootstrapAttempt{branch: branch, codeDeadline: decision, inviteDeadline: &decision}
			expired := attempt.clockError(clock)
			require.ErrorIs(t, store.resolvePersonalDeadline(ctx, expired), humansession.ErrAdmissionCodeExpired)
			before := decision.Add(-time.Second)
			attempt.inviteDeadline = &before
			expired = attempt.clockError(clock)
			for _, cause := range []error{
				preparedEntryFailure(expired, errors.New("rollback unavailable")),
				errors.Join(context.Canceled, expired),
				errors.Join(context.DeadlineExceeded, expired),
			} {
				require.ErrorIs(t, store.resolvePersonalDeadline(ctx, cause), cause)
			}
			interrupted, cancel := context.WithCancel(ctx)
			cancel()
			require.ErrorIs(t, store.resolvePersonalDeadline(interrupted, expired), context.Canceled)
			for _, cause := range []error{
				&pgconn.PgError{Code: "42501", Message: "permission denied"},
				&pgconn.PgError{Code: "P0001", Message: clock.Message},
				errors.New(clock.Message),
				errors.Join(clock, context.Canceled),
				preparedEntryFailure(clock, errors.New("rollback failed")),
			} {
				err := attempt.clockError(cause)
				require.ErrorIs(t, err, cause)
				require.ErrorIs(t, store.resolvePersonalDeadline(ctx, err), cause)
			}
			attempt.close()
			require.ErrorIs(t, attempt.clockError(clock), clock)
		})
	}
	fresh := personalBootstrapAttempt{branch: "fresh", codeDeadline: decision}
	require.ErrorIs(t, fresh.clockError(clock), clock)
}
