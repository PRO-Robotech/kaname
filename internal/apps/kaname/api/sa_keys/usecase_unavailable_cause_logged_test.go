// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package sa_keys

// Проба проходит через use-case и проверяет запись отказа хранилища и
// публичный ответ.

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const saStoreOutageCause = "synthetic-sa-repository-detail-probe"

func TestIssue_StoreUnavailable_LogsSafeDiagnostics(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	chain := iamerr.Wrapf(iamerr.ErrUnavailable, "account lookup: %s", saStoreOutageCause)
	require.Contains(t, chain.Error(), saStoreOutageCause)

	repo := &stubSAClientRepo{
		accountErr: chain,
	}
	u := NewIssueSAKeyUseCase(repo, &stubTx{}, &stubOpsRepo{}).WithOwnIssuance()
	u.WithLogger(logger)

	_, err := u.Execute(context.Background(), IssueInput{
		ServiceAccountID: "sva_test000000000000",
		CreatedByUserID:  "usr_admin00000000000",
	})

	require.Error(t, err, "неотвеченное хранилище обязано прервать выдачу")
	st := status.Convert(err)
	require.Equal(t, codes.Unavailable, st.Code(),
		"признак недоступности обязан доехать кодом: на 500 клиент не повторяет")
	require.Equal(t, shared.UnavailableMessage, st.Message(),
		"текст на проводе обязан остаться ФИКСИРОВАННЫМ: цепочка ведёт к драйверу "+
			"и может нести адрес узла, имя базы и учётную запись")

	journal := buf.String()
	require.Contains(t, journal, "level=WARN")
	require.Contains(t, journal, "op=sa_keys.Issue.accountForServiceAccount")
	require.Contains(t, journal, "grpc_code=Unavailable")
	require.Contains(t, journal, "err_type=")
	require.NotContains(t, journal, saStoreOutageCause)
}

func TestIssue_AddressedRefusal_IsNotRepeatedIntoTheLog(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	const addressed = "ServiceAccount sva_test000000000000 not found"
	repo := &stubSAClientRepo{accountErr: iamerr.Wrapf(iamerr.ErrNotFound, "%s", addressed)}
	u := NewIssueSAKeyUseCase(repo, &stubTx{}, &stubOpsRepo{}).WithOwnIssuance()
	u.WithLogger(logger)

	_, err := u.Execute(context.Background(), IssueInput{
		ServiceAccountID: "sva_test000000000000",
		CreatedByUserID:  "usr_admin00000000000",
	})

	require.Error(t, err)
	st := status.Convert(err)
	require.Equal(t, codes.NotFound, st.Code(), "полоса отсутствия не меняется")
	require.Equal(t, addressed, st.Message(),
		"отказ, адресованный вызывающему, называет причину САМ и доезжает дословно")
	require.Empty(t, buf.String())
}
