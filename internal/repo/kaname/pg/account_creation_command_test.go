// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCapturedAccountIDIssuedRequiresExactRegistryRow(t *testing.T) {
	const id = "issued-example"
	const row = `{"row":{"id":"issued-example"},"xmin":"42","ctid":"(0,1)"}`
	image := func(rows string) []byte { return []byte(`{"tables":{"issued_account_ids":` + rows + `}}`) }
	for _, bad := range [][]byte{
		nil, []byte(`{"tables":{}}`), image("null"), image("[null]"),
		image(`[{"row":{"id":"other-account"}}]`), image("[" + row + "," + row + "]"),
	} {
		issued, err := capturedAccountIDIssued(bad, id)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.False(t, issued)
	}
	issued, err := capturedAccountIDIssued(image("[]"), id)
	require.NoError(t, err)
	require.False(t, issued)
	issued, err = capturedAccountIDIssued(image("["+row+"]"), id)
	require.NoError(t, err)
	require.True(t, issued)
}

func TestStagedAccountCreatePreservesPublicRefusals(t *testing.T) {
	r := kaname.AccountCreateAuthority{Account: domain.Account{ID: "acc00000000000000001", Name: "new-account"}}
	for _, tc := range []struct {
		code, constraint, message string
		want                      error
		text                      string
	}{
		{"23505", "accounts_pkey", "", iamerr.ErrAlreadyExists, "Account acc00000000000000001 already exists"},
		{"23505", "issued_account_ids_pkey", "", iamerr.ErrAlreadyExists, "Account acc00000000000000001 already exists"},
		{"23505", "accounts_name_unique", "", iamerr.ErrAlreadyExists, "Account with name new-account already exists"},
		{"KQ001", "", "identity has reached its limit", iamerr.ErrQuotaExceeded, "identity has reached its limit"},
		{"KQ004", "", "identity has reached its admission rate", iamerr.ErrQuotaRateExceeded, "identity has reached its admission rate"},
	} {
		t.Run(tc.code+tc.constraint, func(t *testing.T) {
			err := accountCreationWriteError(&pgconn.PgError{Code: tc.code, ConstraintName: tc.constraint, Message: tc.message}, r.Account)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.text, iamerr.StripSentinel(err))
		})
	}
}

func TestProtectedFullAccountCreatePreservesPreparedRetryCauses(t *testing.T) {
	target := domain.Account{ID: "acc00000000000000001", AccessLabels: domain.Labels{"team": "protected"}}
	for _, tc := range []struct {
		name string
		open error
		body error
	}{
		{name: "prewait source changed", open: &pgconn.PgError{Code: "P1034", Message: "private prewait cause"}},
		{name: "prewait population changed", open: kaname.ErrAuthorityClassificationChanged},
		{name: "body lock conflict", body: &pgconn.PgError{Code: "40P01", Message: "private body cause"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, rolledBack, committed := 0, 0, 0
			var firstBudget any
			err := executePreparedAttempts(context.Background(), func(ctx context.Context) (*preparedControlTx, error) {
				opened++
				require.True(t, preparedSingleEntry(ctx))
				if opened == 1 {
					firstBudget = preparedAdministrativeReadBudget(ctx)
					if tc.open != nil {
						err := accountCreationAttemptError(ctx, tc.open, target)
						require.Equal(t, tc.open, err)
						return nil, err
					}
				} else {
					require.Same(t, firstBudget, preparedAdministrativeReadBudget(ctx))
					if tc.body != nil {
						require.Equal(t, 1, rolledBack)
					}
				}
				return &preparedControlTx{commit: func() error { committed++; return nil },
					rollback: func(context.Context) error { rolledBack++; return nil }}, nil
			}, func(ctx context.Context, _ *preparedControlTx) error {
				if opened == 1 {
					err := accountCreationAttemptError(ctx, tc.body, target)
					require.Equal(t, tc.body, err)
					return err
				}
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, 2, opened)
			require.Equal(t, 1, committed)
		})
	}
}

func TestProtectedFullAccountCreateSourceErrorIsOpaqueAfterRetryBoundary(t *testing.T) {
	target := domain.Account{AccessLabels: domain.Labels{"team": "protected"}}
	cause := &pgconn.PgError{Code: "P1034", Message: "private source details"}
	for _, err := range []error{cause, errors.Join(kaname.ErrSourceUnconfirmed, cause)} {
		mapped := accountCreationAttemptError(context.Background(), err, target)
		require.ErrorIs(t, mapped, iamerr.ErrUnavailable)
		var sqlErr *pgconn.PgError
		require.ErrorAs(t, mapped, &sqlErr)
		require.Same(t, cause, sqlErr)
		public := status.Convert(shared.MapRepoErr(mapped))
		require.Equal(t, codes.Unavailable, public.Code())
		require.Equal(t, shared.UnavailableMessage, public.Message())
	}

	cleanup := errors.New("private rollback failure")
	opened := 0
	err := executePreparedAttempts(context.Background(), func(ctx context.Context) (*preparedControlTx, error) {
		opened++
		return nil, accountCreationAttemptError(ctx, preparedEntryFailure(cause, cleanup), target)
	}, func(context.Context, *preparedControlTx) error {
		t.Fatal("failed entry must not invoke the body")
		return nil
	})
	require.ErrorIs(t, err, iamerr.ErrUnavailable)
	require.ErrorIs(t, err, cleanup)
	require.Equal(t, 1, opened)
}
