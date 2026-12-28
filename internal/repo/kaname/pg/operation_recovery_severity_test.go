// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestOperationRecoveryPostgresSeverity(t *testing.T) {
	server := func(localized, stable, code string) error {
		return fmt.Errorf("commit: %w", &pgconn.PgError{Severity: localized, SeverityUnlocalized: stable, Code: code})
	}
	for _, tc := range []struct {
		name                string
		err                 error
		rolledBack, skipRow bool
	}{
		{"localized", server("ОШИБКА", "ERROR", "23514"), true, true},
		{"legacy", server("ERROR", "", "23514"), true, true},
		{"conflict", server("ОШИБКА", "ERROR", "40001"), true, false},
		{"fatal", server("ERROR", "FATAL", "23514"), false, false},
		{"missing", server("", "", "23514"), false, false},
		{"driver-rollback", pgx.ErrTxCommitRollback, true, false},
		{"lost-reply", io.ErrUnexpectedEOF, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.rolledBack, revocationCommitRolledBack(tc.err))
			require.Equal(t, tc.skipRow, rejectedRecoveryRow(tc.err, true, pgx.ErrTxClosed))
			require.Equal(t, tc.skipRow, rejectedRecoveryRow(tc.err, false, nil))
			require.False(t, rejectedRecoveryRow(tc.err, false, pgx.ErrTxClosed))
			require.False(t, rejectedRecoveryRow(tc.err, false, errors.New("rollback not confirmed")))
		})
	}
}
