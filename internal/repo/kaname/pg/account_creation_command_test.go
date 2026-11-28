// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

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
