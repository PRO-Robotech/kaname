// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"errors"
	"fmt"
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
	conflict := &pgconn.PgError{Code: "40001", Message: "full policy population changed"}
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
			synctest.Test(t, func(t *testing.T) {
				attempts := 0
				last := &pgconn.PgError{Code: "40001", Message: "last population conflict"}
				failures := []error{conflict, tc.middle, last}
				_, err := runBindingWithdrawalAttempts(t.Context(), tc.kind, func() (domain.AccessBinding, error) {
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
		})
	}
}

func TestBindingWithdrawalStopsAfterCleanupFailure(t *testing.T) {
	failed := preparedEntryFailure(&pgconn.PgError{Code: "40001"}, errors.New("rollback failed"))
	attempts := 0
	_, err := runBindingWithdrawalAttempts(t.Context(), kaname.BindingWithdrawalRevoke, func() (domain.AccessBinding, error) {
		attempts++
		return domain.AccessBinding{}, failed
	})
	require.ErrorIs(t, err, failed)
	require.Equal(t, 1, attempts)
}
