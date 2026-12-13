// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"testing/synctest"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestBindingWithdrawalSerializationExhaustion(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	phases := [authorityEntryAttempts]string{"hold-policy", "recheck-binding-epoch", "commit-withdrawal"}
	conflict := &pgconn.PgError{Code: "40001", Message: "private SQL text", Detail: "private binding ID"}
	backendStatus, err := status.New(codes.Aborted, "private status message").WithDetails(wrapperspb.String("private status detail"))
	require.NoError(t, err)
	backendErr := backendStatus.Err()
	for _, tc := range []struct {
		name      string
		kind      kaname.BindingWithdrawalKind
		middle    error
		last      error
		canonical bool
	}{
		{"revoke", kaname.BindingWithdrawalRevoke, conflict, conflict, true},
		{"delete", kaname.BindingWithdrawalDelete, conflict, conflict, true},
		{"expiry", kaname.BindingWithdrawalExpiry, conflict, conflict, false},
		{"mixed", kaname.BindingWithdrawalRevoke, &pgconn.PgError{Code: "40P01"}, conflict, false},
		{"wrapped", kaname.BindingWithdrawalRevoke, conflict, fmt.Errorf("private driver wrapper: %w", conflict), false},
		{"aborted status", kaname.BindingWithdrawalRevoke, conflict, backendErr, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			synctest.Test(t, func(t *testing.T) {
				attempts := 0
				failures := []error{conflict, tc.middle, tc.last}
				_, err := runBindingWithdrawalAttempts(t.Context(), tc.kind, func(observed *bindingWithdrawalConflict) (domain.AccessBinding, error) {
					if tc.kind == kaname.BindingWithdrawalExpiry {
						require.Nil(t, observed)
					} else {
						require.NotNil(t, observed)
					}
					observed.setPhase(phases[attempts])
					attempts++
					return domain.AccessBinding{}, failures[attempts-1]
				})
				require.Equal(t, len(failures), attempts)
				require.ErrorIs(t, err, iamerr.ErrAborted)
				require.ErrorIs(t, err, tc.last)
				var exhausted preparedAttemptsExhausted
				require.Equal(t, tc.canonical, errors.As(err, &exhausted))
				if tc.last != backendErr {
					var cause *pgconn.PgError
					require.ErrorAs(t, err, &cause)
					require.Same(t, conflict, cause)
				}
				assertBindingTerminalFailure(t, err, "binding withdrawal retry exhausted", tc.canonical)
			})
			if !tc.canonical {
				require.Empty(t, logs.String())
				return
			}
			require.NotContains(t, logs.String(), "private")
			var record struct {
				Message   string                                            `json:"msg"`
				Conflicts [authorityEntryAttempts]bindingWithdrawalConflict `json:"serialization_conflicts"`
			}
			require.NoError(t, json.Unmarshal(logs.Bytes(), &record))
			require.Equal(t, "binding "+tc.name+" serialization retry budget exhausted", record.Message)
			require.Equal(t, [authorityEntryAttempts]bindingWithdrawalConflict{
				{Phase: phases[0], SQLState: "40001"},
				{Phase: phases[1], SQLState: "40001"},
				{Phase: phases[2], SQLState: "40001"},
			}, record.Conflicts)
		})
	}
}

func assertBindingTerminalFailure(t *testing.T, err error, fallback string, canonical bool) {
	t.Helper()
	wantSync, wantTerminal := fallback, fallback
	if canonical {
		wantSync, wantTerminal = iamerr.SerializationConflictSyncText, iamerr.SerializationConflictTerminalText
	}
	public := status.Convert(shared.MapRepoErr(err))
	require.Equal(t, codes.Aborted, public.Code())
	require.Equal(t, wantSync, public.Message())
	op := shared.InlineOperationToProto(&operations.Operation{Done: true, Error: public.Proto()})
	require.Equal(t, int32(codes.Aborted), op.GetError().GetCode())
	require.Equal(t, wantTerminal, op.GetError().GetMessage())
	require.Empty(t, op.GetError().GetDetails())
	require.NotContains(t, err.Error(), "private")
}

func TestBindingWithdrawalStopsAfterCleanupFailure(t *testing.T) {
	failed := preparedEntryFailure(&pgconn.PgError{Code: "40001"}, errors.New("rollback failed"))
	attempts := 0
	_, err := runBindingWithdrawalAttempts(t.Context(), kaname.BindingWithdrawalRevoke, func(*bindingWithdrawalConflict) (domain.AccessBinding, error) {
		attempts++
		return domain.AccessBinding{}, failed
	})
	require.ErrorIs(t, err, failed)
	require.Equal(t, 1, attempts)
}
