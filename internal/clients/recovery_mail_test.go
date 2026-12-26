// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package clients_test

// recovery_mail_test.go — ВТОРОЙ вид письма в той же полосе (фаза Ф5, задача
// PRO-Robotech/kacho#1271; приёмка `docs/engineering/acceptance/recovery-of-access.md`,
// Р3, сценарии Ф5-09 (сторона применителя), Ф5-12, Ф5-13).
//
// Утверждается ОБЩНОСТЬ: письмо восстановления сдаёт тот же транспорт, исход
// ложится в те же клетки, отказ по настройке отравляет строку так же. Второй
// отправитель одного вида — находка гейта `TestEveryMailKindHasExactlyOneSender`,
// а не этой пробы: здесь судится поведение применителя, там — дерево.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/outbox/drainer"

	"github.com/PRO-Robotech/kaname/internal/clients"
)

// Test_MailApplier_RecoveryKindIsSentByTheSameTransportIntoTheSameCells —
// Ф5-09 (сторона применителя), Р3: вид `mail.recovery.send` принимается тем же
// применителем, транспорт получает событие с этим видом, клетка «сдано» растёт
// наравне с приглашением.
func Test_MailApplier_RecoveryKindIsSentByTheSameTransportIntoTheSameCells(t *testing.T) {
	t.Parallel()
	obs := newRecordingObserver()
	var got clients.MailEvent
	calls := 0
	apply := clients.NewInviteMailApplier(sendFunc(func(_ context.Context, ev clients.MailEvent) error {
		calls++
		got = ev
		return nil
	}), obs, nil)

	require.NoError(t, apply(context.Background(), clients.EventRecoveryMailSend,
		clients.MailEvent{To: "who@example.invalid", UserID: "usr-1", Code: "ABCDE-FGHJK"}))

	require.Equal(t, 1, calls, "письмо восстановления сдаёт ТОТ ЖЕ транспорт")
	assert.Equal(t, clients.EventRecoveryMailSend, got.Kind, "вид события доезжает до транспорта: по нему выбирается тело письма")
	assert.Equal(t, "ABCDE-FGHJK", got.Code)
	assert.Equal(t, 1, obs.count(clients.InviteMailOutcomeSent), "клетка «сдано» общая для обоих видов")
	assert.Equal(t, 0, obs.count(clients.InviteMailOutcomeTransient))
	assert.Equal(t, 0, obs.count(clients.InviteMailOutcomeMisconfigured))
}

// Test_MailApplier_RecoveryRowWithoutACodeIsPermanentlyRefused — строка вида
// восстановления без кода нерастолковываема: письмо без предъявителя не
// восстанавливает ничего, и повтор этого не изменит. Транспорт не зовётся.
func Test_MailApplier_RecoveryRowWithoutACodeIsPermanentlyRefused(t *testing.T) {
	t.Parallel()
	obs := newRecordingObserver()
	apply := clients.NewInviteMailApplier(sendFunc(func(context.Context, clients.MailEvent) error {
		t.Fatal("применитель не вправе сдавать письмо восстановления без кода")
		return nil
	}), obs, nil)

	err := apply(context.Background(), clients.EventRecoveryMailSend,
		clients.MailEvent{To: "who@example.invalid", UserID: "usr-1"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, drainer.ErrPermanent), "строка без кода — постоянный отказ, не вечный повтор")
	assert.Equal(t, 0, obs.count(clients.InviteMailOutcomeSent))

	// Положительный близнец — приглашение кода не несёт и не обязано.
	sent := 0
	applyOK := clients.NewInviteMailApplier(sendFunc(func(context.Context, clients.MailEvent) error {
		sent++
		return nil
	}), obs, nil)
	require.NoError(t, applyOK(context.Background(), clients.EventInviteMailSend,
		clients.MailEvent{To: "who@example.invalid", UserID: "usr-1"}))
	assert.Equal(t, 1, sent)
}

// Test_MailApplier_RecoveryKindSettingsRefusalIsItsOwnCell — Ф5-13 со стороны
// применителя: отказ по настройке на письме восстановления ложится в клетку
// настройки и отравляет строку; временный — в клетку «лечится временем» и
// ретраится. Тот же закрытый набор, что у приглашения (Ф5-12, Р3).
func Test_MailApplier_RecoveryKindSettingsRefusalIsItsOwnCell(t *testing.T) {
	t.Parallel()

	t.Run("по настройке — своя клетка, постоянный отказ", func(t *testing.T) {
		t.Parallel()
		obs := newRecordingObserver()
		apply := clients.NewInviteMailApplier(sendFunc(func(context.Context, clients.MailEvent) error {
			return clients.ErrMailMisconfigured
		}), obs, nil)
		err := apply(context.Background(), clients.EventRecoveryMailSend,
			clients.MailEvent{To: "who@example.invalid", UserID: "usr-1", Code: "ABCDE-FGHJK"})
		require.Error(t, err)
		assert.True(t, errors.Is(err, drainer.ErrPermanent))
		assert.Equal(t, 1, obs.count(clients.InviteMailOutcomeMisconfigured))
		assert.Equal(t, 0, obs.count(clients.InviteMailOutcomeTransient))
	})

	t.Run("временный — лечится временем, ретраится", func(t *testing.T) {
		t.Parallel()
		obs := newRecordingObserver()
		apply := clients.NewInviteMailApplier(sendFunc(func(context.Context, clients.MailEvent) error {
			return errors.Join(clients.ErrMailTransient, context.DeadlineExceeded)
		}), obs, nil)
		err := apply(context.Background(), clients.EventRecoveryMailSend,
			clients.MailEvent{To: "who@example.invalid", UserID: "usr-1", Code: "ABCDE-FGHJK"})
		require.Error(t, err)
		assert.False(t, errors.Is(err, drainer.ErrPermanent))
		assert.Equal(t, 1, obs.count(clients.InviteMailOutcomeTransient))
	})
}

// Test_RenderRecoveryMail_CarriesTheCodeAndNamesNoDelivery — тело письма
// восстановления: несёт код и срок, говорит об ОТПРАВКЕ и не произносит
// «доставлено» (Р15 ID-MAIL-1 — тот же довод, что у приглашения), и код в нём
// НЕ является частью адреса: полоса кодовая, магической ссылки нет (Ф5 §1.2).
func Test_RenderRecoveryMail_CarriesTheCodeAndNamesNoDelivery(t *testing.T) {
	t.Parallel()
	deadline := time.Date(2026, 12, 26, 11, 15, 27, 123456000, time.FixedZone("MSK", 3*60*60))
	body := string(clients.RenderRecoveryMail(clients.MailRelay{
		From: "kacho@example.invalid", FromName: "Облако", LoginURL: "https://console.example.invalid/login",
	}, clients.MailEvent{To: "who@example.invalid", Code: "ABCDE-FGHJK", CodeExpiresAt: deadline}))

	assert.Contains(t, body, "ABCDE-FGHJK", "письмо несёт код — иначе предъявлять нечего")
	assert.Contains(t, body, "Код действует до 26.12.2026 08:15:27.123456 UTC и применяется один раз.")
	assert.NotContains(t, body, "с момента отправки")
	lowered := strings.ToLower(body)
	for _, forbidden := range []string{"доставлен", "delivered"} {
		assert.NotContains(t, lowered, forbidden)
	}
	assert.NotContains(t, body, "ABCDE-FGHJK\n", "заголовки не несут код: он только в теле")
	for _, line := range strings.Split(body, "\r\n") {
		if strings.Contains(line, "ABCDE-FGHJK") {
			assert.NotContains(t, line, "http", "код не вплетён в адрес: ссылки-предъявителя письмо не несёт")
		}
	}
	assert.Contains(t, body, "Облако", "имя отправителя — из настройки, как у приглашения")
}

func TestRenderRecoveryMailWithOnlyLegacyMinutes(t *testing.T) {
	t.Parallel()
	event, err := clients.DecodeMailEvent([]byte(`{"to":"who@example.invalid","code":"ABCDE-FGHJK","code_valid_minutes":5}`))
	require.NoError(t, err)
	letter := string(clients.RenderRecoveryMail(clients.MailRelay{From: "kacho@example.invalid"}, event))
	assert.Contains(t, letter, "ABCDE-FGHJK")
	assert.Contains(t, letter, "Код применяется один раз.")
	assert.NotContains(t, letter, "Код действует")
}

func TestMailApplierUsesDatabaseDeadlineAfterClaim(t *testing.T) {
	t.Parallel()
	// The pod wall clock would allow the send. The deadline on the database
	// clock has elapsed since the earlier claim.
	databaseTime := time.Now().UTC().Add(time.Hour)
	sample := time.Now().Add(-10 * time.Second)
	event := clients.MailEvent{
		To: "who@example.invalid", Code: "ABCDE-FGHJK", CodeExpiresAt: databaseTime.Add(5 * time.Second),
		Delivery: &clients.MailDeliveryStamp{DatabaseTime: databaseTime, ClockSampleStart: sample},
	}
	sends := 0
	apply := clients.NewInviteMailApplier(sendFunc(func(ctx context.Context, _ clients.MailEvent) error {
		sends++
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.Equal(t, sample.Add(time.Minute), deadline)
		return nil
	}), nil, nil)
	err := apply(t.Context(), clients.EventRecoveryMailSend, event)
	require.ErrorIs(t, err, clients.ErrRecoveryMailExpired)
	require.ErrorIs(t, err, drainer.ErrPermanent)
	require.Zero(t, sends)

	event.CodeExpiresAt = databaseTime.Add(time.Minute)
	require.NoError(t, apply(t.Context(), clients.EventRecoveryMailSend, event))
	require.Equal(t, 1, sends)
}
