// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

// MAIL-34 и MAIL-35 приёмки ID-MAIL-1 (kacho#1774): метаданные операций
// приглашения несут идентификаторы человека и аккаунта и не объявляют ссылку.

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
)

func TestMAIL34_InviteMetadataOmitsTheLink(t *testing.T) {
	for _, md := range []protoreflect.ProtoMessage{&iamv1.CreateMembershipMetadata{}, &iamv1.ResendInviteMetadata{}} {
		descriptor := md.ProtoReflect().Descriptor()
		require.Nil(t, descriptor.Fields().ByName("magic_link_url"), "%s объявляет ссылку приглашения", descriptor.FullName())
	}
}

// TestMAIL35_InviteMetadataStillCarriesTheIdentifiers — положительный контроль:
// метаданные операции приглашения по-прежнему собираются и несут человека и
// аккаунт. Предикат различает «поле снято» и «метаданные не собираются вовсе»:
// он спрашивает ЗАПОЛНЕННУЮ операцию, а не форму сообщения.
func TestMAIL35_InviteMetadataStillCarriesTheIdentifiers(t *testing.T) {
	repo := &invPrincRepo{}
	ops := newFakeUsrOps()
	uc := NewInviteUserUseCase(repo, ops, invPrincAllowAll{}).WithInviteMailRateLimit(cmMailLimit, nil)
	op, err := uc.CreateMembership(cmCtx(), membershipapp.CreateInput{
		AccountID: invPrincAccount,
		Email:     invPrincEmail,
	})
	require.NoError(t, err)
	stored := awaitUsrOp(t, ops, op.ID)
	require.Nil(t, stored.Error)
	got := &iamv1.CreateMembershipMetadata{}
	require.NoError(t, stored.Metadata.UnmarshalTo(got))
	require.NotEmpty(t, got.GetUserId(), "метаданные не несут человека")
	require.Equal(t, invPrincAccount, got.GetAccountId(), "метаданные не несут аккаунт")
}
