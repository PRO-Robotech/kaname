// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user_tokens

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// OH-14. Сравнение идёт с первым аргументом MarkDone. Фоновая очистка
// или маскирование на чтении не исправят ошибку на границе записи.
func TestIssue_KeypairOnlyInDirectReply(t *testing.T) {
	ops := &stubOpsRepo{}
	uc := newIssueUCForTest(&stubUserClientRepo{}, ops)
	op, err := uc.Execute(context.Background(), IssueInput{UserID: "usr00000000000000001", CreatedByUserID: "usr00000000000000001"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	waitForOp(t, ops)
	if ops.lastErr != nil || ops.lastResp == nil {
		t.Fatal("нет подтверждённой выдачи")
	}
	var persisted, shown iamv1.IssueUserTokenResponse
	if err := ops.lastResp.UnmarshalTo(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.GetPrivateKeyPem() != "" || persisted.GetSecret() != "" {
		t.Fatal("MarkDone получил одноразовое поле")
	}
	if op == nil || !op.Done || op.Error != nil || op.Response == nil {
		t.Fatal("нет завершённого прямого ответа")
	}
	if err := op.Response.UnmarshalTo(&shown); err != nil {
		t.Fatal(err)
	}
	if shown.GetPrivateKeyPem() == "" || shown.GetPublicKeyPem() == "" || shown.GetKeyId() == "" || shown.GetKeyId() != shown.GetClientId() {
		t.Fatal("неполный прямой ответ")
	}
	shown.PrivateKeyPem = ""
	if !proto.Equal(&shown, &persisted) {
		t.Fatal("после исключения закрытого ключа тела ответа должны совпадать")
	}
}
