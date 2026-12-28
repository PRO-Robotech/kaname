// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMapOperationAdmissionErr(t *testing.T) {
	refusal := &pgconn.PgError{
		Code: "55000", ConstraintName: "operation_admission_closed",
		Message: "private trigger message", Detail: "private trigger detail",
	}
	err := mapOperationAdmissionErr(fmt.Errorf("repo.Create: %w", refusal))
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
	require.NotErrorIs(t, err, refusal)
	require.NoError(t, mapOperationAdmissionErr(nil))

	for _, unrelated := range []*pgconn.PgError{
		{Code: "55000", Message: refusal.Message},
		{Code: "55000", ConstraintName: "account_scope_unconfirmed"},
		{Code: "42501", ConstraintName: refusal.ConstraintName},
	} {
		original := fmt.Errorf("repo.Create: %w", unrelated)
		require.Equal(t, original, mapOperationAdmissionErr(original))
	}
}
