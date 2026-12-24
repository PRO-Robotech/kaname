// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

func TestSAKeyTrustLimitPrecedesTransactionWork(t *testing.T) {
	row := domain.ServiceAccountOAuthClient{
		TrustedSubjects: make([]domain.TrustedSubject, domain.MaxTrustedSubjectsPerKey+1),
		CredentialKind:  domain.CredentialKindFederated,
	}
	image, trust, err := encodeSAKeyIssue(row)
	require.ErrorIs(t, err, iamerr.ErrInvalidArg)
	require.Nil(t, image)
	require.Nil(t, trust)
	_, err = new(SAOAuthClientRepo).Insert(t.Context(), nil, row)
	require.ErrorIs(t, err, iamerr.ErrInvalidArg)
	err = new(TrustedIssuerRepo).InsertTrustedIssuers(t.Context(), nil, row.ID, row.TrustedSubjects, nil)
	require.ErrorIs(t, err, iamerr.ErrInvalidArg)
}
