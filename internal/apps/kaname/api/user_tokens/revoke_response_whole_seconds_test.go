// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// revoke_response_whole_seconds_test.go — время в исходе отзыва удостоверения
// человека несётся целыми секундами (kaname#1074): конвенция контракта
// усекает время на проводе до секунды на каждом ресурсе и под-записи, и одно
// сообщение операции не несёт двух времён разной точности (`createdAt`
// операции — целые секунды).
package user_tokens

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

func TestRevokeUserTokenResponse_UsesRecordedTimeAtWholeSeconds(t *testing.T) {
	owner := domain.UserID("usr00000000000000001")
	credential := domain.UserOAuthClientID("uoc00000000000000001")
	repo := &stubUserClientRepo{getRow: domain.UserOAuthClient{ID: credential, UserID: owner}}
	usecase := NewRevokeUserTokenUseCase(repo, &stubTx{}, &stubOpsRepo{})

	packed, err := usecase.doRevoke(t.Context(), RevokeInput{UserID: owner, TokenID: credential}, "")
	require.NoError(t, err)
	require.True(t, repo.deleted)

	var resp iamv1.RevokeUserTokenResponse
	require.NoError(t, packed.UnmarshalTo(&resp))
	require.Equal(t, string(credential), resp.GetTokenId())
	require.NotNil(t, resp.GetRevokedAt())

	require.Equal(t, stubRevokeRecordedAt.Truncate(time.Second), resp.GetRevokedAt().AsTime())
	require.Zero(t, resp.GetRevokedAt().GetNanos())
}
