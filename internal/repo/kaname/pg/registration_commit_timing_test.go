// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"io"
	"testing"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type registrationCommitTimingTx struct {
	pgx.Tx
	sealErr, commitErr error
	commits            int
}

func (tx *registrationCommitTimingTx) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, tx.sealErr
}

func (tx *registrationCommitTimingTx) Commit(context.Context) error {
	tx.commits++
	return tx.commitErr
}

func TestRegistrationCommitTimingDistinguishesSealAndDriverCommit(t *testing.T) {
	rejected := &pgconn.PgError{Code: "40001", SeverityUnlocalized: "ERROR"}
	for _, tc := range []struct {
		name               string
		sealErr, commitErr error
		result             kaname.RegistrationCommitResult
	}{
		{name: "seal refused", sealErr: rejected},
		{name: "commit acknowledged", result: kaname.RegistrationCommitAcknowledged},
		{name: "commit rejected", commitErr: rejected, result: kaname.RegistrationCommitRejected},
		{name: "commit unconfirmed", commitErr: io.ErrUnexpectedEOF, result: kaname.RegistrationCommitUnconfirmed},
		{name: "database reports uncertainty", commitErr: &pgconn.PgError{Code: "40003", SeverityUnlocalized: "ERROR"}, result: kaname.RegistrationCommitUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, timing := kaname.WithRegistrationTiming(t.Context())
			finish := kaname.MeasureRegistrationAttempt(ctx)
			base := &registrationCommitTimingTx{sealErr: tc.sealErr, commitErr: tc.commitErr}
			tx := &parallelRegistrationTx{Tx: base}
			if tc.sealErr != nil {
				require.ErrorIs(t, tx.Commit(ctx), tc.sealErr)
				require.Zero(t, base.commits)
			} else {
				require.ErrorIs(t, tx.Commit(ctx), tc.commitErr)
				require.Equal(t, 1, base.commits)
			}
			finish()
			require.Len(t, timing.Attempts, 1)
			attempt := timing.Attempts[0]
			require.Contains(t, attempt.PhasesNS, "seal")
			_, reachedCommit := attempt.PhasesNS["commit"]
			require.Equal(t, tc.sealErr == nil, reachedCommit)
			require.Equal(t, tc.result, attempt.CommitResult)
			require.Equal(t, tc.result == kaname.RegistrationCommitUnconfirmed, timing.LastCommitUnconfirmed())
		})
	}
}
