// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type loginTOTPProbeTx struct {
	pgx.Tx
	t              *testing.T
	err            error
	queries, scans int
}

func (tx *loginTOTPProbeTx) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	tx.t.Helper()
	tx.queries++
	require.Equal(tx.t, "SELECT true FROM ONLY kaname.user_login_methods WHERE user_id=$1 AND kind='totp' AND state='active' FOR SHARE NOWAIT", strings.Join(strings.Fields(query), " "))
	require.Equal(tx.t, []any{"operator"}, args)
	return tx
}

func (tx *loginTOTPProbeTx) Scan(dest ...any) error {
	tx.t.Helper()
	tx.scans++
	require.Len(tx.t, dest, 1)
	out, ok := dest[0].(*bool)
	require.True(tx.t, ok)
	if tx.err == nil {
		*out = true
	}
	return tx.err
}

func TestHoldActiveLoginTOTPReadsOnlyEnrollment(t *testing.T) {
	failure := errors.New("read failed")
	for _, tc := range []struct {
		name    string
		err     error
		active  bool
		wantErr error
	}{
		{"active", nil, true, nil},
		{"absent", pgx.ErrNoRows, false, nil},
		{"conflict", &pgconn.PgError{Code: "55P03"}, false, iamerr.ErrAborted},
		{"failure", failure, false, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &loginTOTPProbeTx{t: t, err: tc.err}
			active, err := holdActiveLoginTOTP(t.Context(), tx, "operator")
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.active, active)
			require.Equal(t, 1, tx.queries)
			require.Equal(t, 1, tx.scans)
		})
	}
}
