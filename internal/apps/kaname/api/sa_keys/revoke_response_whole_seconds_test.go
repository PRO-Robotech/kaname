// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// revoke_response_whole_seconds_test.go — время в исходе отзыва ключа
// сервисной учётной записи несётся целыми секундами (kaname#1074): конвенция
// контракта усекает время на проводе до секунды на каждом ресурсе и под-записи,
// и одно сообщение операции не несёт двух времён разной точности (`createdAt`
// операции — целые секунды).
package sa_keys

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

func TestRevokeSAKeyResponse_UsesRecordedTimeAtWholeSeconds(t *testing.T) {
	owner := domain.ServiceAccountID("sva00000000000000001")
	credential := domain.SAOAuthClientID("soc00000000000000001")
	repo := &stubSAClientRepo{getRow: domain.ServiceAccountOAuthClient{ID: credential, SvaID: owner}}
	usecase := NewRevokeSAKeyUseCase(repo, &stubTx{}, &stubOpsRepo{})

	packed, err := usecase.doRevoke(t.Context(), RevokeInput{ServiceAccountID: owner, KeyID: credential}, "")
	require.NoError(t, err)
	require.True(t, repo.deleted)

	var resp iamv1.RevokeSAKeyResponse
	require.NoError(t, packed.UnmarshalTo(&resp))
	require.Equal(t, string(credential), resp.GetKeyId())
	require.NotNil(t, resp.GetRevokedAt())

	require.Equal(t, stubRevokeRecordedAt.Truncate(time.Second), resp.GetRevokedAt().AsTime())
	require.Zero(t, resp.GetRevokedAt().GetNanos())
}
