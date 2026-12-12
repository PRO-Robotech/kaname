// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

func TestLogMappedErr_RecordsSafeDiagnostics(t *testing.T) {
	const op = "probe.repository"
	const probe = "synthetic-driver-text-probe"

	for _, tt := range []struct {
		name        string
		err         error
		code        codes.Code
		level       slog.Level
		message     string
		sqlState    string
		hasRawProbe bool
	}{
		{
			name:        "driver text with structured SQLSTATE",
			err:         fmt.Errorf("repository read: %w", &pgconn.PgError{Code: "XX000", Message: probe}),
			code:        codes.Internal,
			level:       slog.LevelError,
			message:     "repository call failed",
			sqlState:    "XX000",
			hasRawProbe: true,
		},
		{
			name:        "unavailable preserves WARN",
			err:         fmt.Errorf("%w: %w", iamerr.ErrUnavailable, &pgconn.PgError{Code: "08006", Message: probe}),
			code:        codes.Unavailable,
			level:       slog.LevelWarn,
			message:     "repository call unavailable",
			sqlState:    "08006",
			hasRawProbe: true,
		},
		{
			name:     "adapter code-only form",
			err:      iamerr.Wrapf(iamerr.ErrInternal, "database error: sqlstate P1035"),
			code:     codes.Internal,
			level:    slog.LevelError,
			message:  "repository call failed",
			sqlState: "P1035",
		},
		{
			name:        "malformed structured SQLSTATE",
			err:         &pgconn.PgError{Code: "XX000 " + probe, Message: probe},
			code:        codes.Internal,
			level:       slog.LevelError,
			message:     "repository call failed",
			hasRawProbe: true,
		},
		{
			name:        "malformed adapter code-only form",
			err:         iamerr.Wrapf(iamerr.ErrInternal, "database error: sqlstate XX000 %s", probe),
			code:        codes.Internal,
			level:       slog.LevelError,
			message:     "repository call failed",
			hasRawProbe: true,
		},
		{
			name:    "plain error text resembling adapter code",
			err:     errors.New("database error: sqlstate XX000"),
			code:    codes.Internal,
			level:   slog.LevelError,
			message: "repository call failed",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.hasRawProbe {
				require.ErrorContains(t, tt.err, probe)
			}
			mapped := MapRepoErr(tt.err)
			require.Equal(t, tt.code, status.Code(mapped))

			var output bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&output, nil))
			got := LogMappedErr(t.Context(), logger, op, tt.err, mapped)
			require.Same(t, mapped, got)
			require.NotContains(t, output.String(), probe)

			var record map[string]string
			require.NoError(t, json.Unmarshal(output.Bytes(), &record))
			delete(record, slog.TimeKey)
			want := map[string]string{
				slog.LevelKey:   tt.level.String(),
				slog.MessageKey: tt.message,
				"op":            op,
				"grpc_code":     tt.code.String(),
				"err_type":      fmt.Sprintf("%T", tt.err),
			}
			if tt.sqlState != "" {
				want["sqlstate"] = tt.sqlState
			}
			require.Equal(t, want, record)
		})
	}
}
