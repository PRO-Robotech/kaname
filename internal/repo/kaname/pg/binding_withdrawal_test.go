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

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestBindingWithdrawalSerializationExhaustion(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	phases := [authorityEntryAttempts]string{"hold-policy", "recheck-binding-epoch", "commit-withdrawal"}
	conflict := &pgconn.PgError{Code: "40001", Message: "private SQL text", Detail: "private binding ID"}
	for _, tc := range []struct {
		name      string
		kind      kaname.BindingWithdrawalKind
		middle    error
		canonical bool
	}{
		{"revoke", kaname.BindingWithdrawalRevoke, conflict, true},
		{"delete", kaname.BindingWithdrawalDelete, conflict, true},
		{"expiry", kaname.BindingWithdrawalExpiry, conflict, false},
		{"mixed", kaname.BindingWithdrawalRevoke, &pgconn.PgError{Code: "40P01"}, false},
		{"wrapped", kaname.BindingWithdrawalRevoke, fmt.Errorf("mapped: %w", conflict), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			synctest.Test(t, func(t *testing.T) {
				attempts := 0
				last := &pgconn.PgError{Code: "40001", Message: "last population conflict"}
				failures := []error{conflict, tc.middle, last}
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
				require.ErrorIs(t, err, last)
				mapped := status.Convert(shared.MapRepoErr(err))
				require.Equal(t, codes.Aborted, mapped.Code())
				var exhausted preparedAttemptsExhausted
				if tc.canonical {
					require.ErrorAs(t, err, &exhausted)
					require.Equal(t, iamerr.SerializationConflictSyncText, mapped.Message())
				} else {
					require.False(t, errors.As(err, &exhausted))
					require.Contains(t, mapped.Message(), "binding withdrawal retry exhausted")
				}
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
