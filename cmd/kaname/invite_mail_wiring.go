// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// invite_mail_wiring.go — дренаж очереди писем приглашения, возврат отравленных
// строк и наблюдаемость этой очереди.
//
// Основание: приёмка доставки писем ID-MAIL-1, Р23 и Р25;
// объём §10 пп. 20–21, порядок §11 шаг 8а.
//
// # ДВЕ ВЕЛИЧИНЫ ЖИВУТ В РАЗНЫХ МЕСТАХ, И ЭТО НЕ СЛУЧАЙНОСТЬ
//
// Предел времени на ПОПЫТКУ принадлежит ОТПРАВИТЕЛЮ: он ограничивает один
// разговор с почтовым узлом и наблюдаем только на узле, который соединение
// принял и молчит. Число ПОВТОРОВ принадлежит ДРЕНАЖУ: оно ограничивает, сколько
// раз строка будет предъявлена отправителю. Величины разные, предметы разные, и
// подменять одну другой нельзя ни в какую сторону — «ограниченный повтор» без
// предела попытки ограничивает число попыток, каждая из которых вправе висеть
// вечно (§«Per-call deadline на КАЖДОМ внешнем вызове»).
//
// # ТЕРПЕНИЕ ДРЕНАЖА БОЛЬШЕ ПРЕДЕЛА ПОПЫТКИ, И ЭТО ТРЕБОВАНИЕ
//
// Если бы `ApplyTimeout` был меньше предела попытки, разговор обрывал бы ВСЕГДА
// дренаж, и предел отправителя не фигурировал бы ни в одном исходе — то есть
// величина была бы объявлена и не исполнялась бы никогда. Поэтому терпение
// выводится ИЗ предела попытки, а не назначается рядом с ним: два независимо
// выбранных числа разошлись бы молча.
package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/outbox"
	outboxmetrics "github.com/PRO-Robotech/corelib/outbox/metrics"

	"github.com/PRO-Robotech/corelib/retention"
	"github.com/PRO-Robotech/kaname/internal/mailaddr"
	"github.com/PRO-Robotech/kaname/internal/maildelivery"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/clients"
)

// applyTimeoutHeadroom — насколько терпение дренажа превышает предел попытки
// внешнего разговора.
//
// Величина названа решением: она покрывает установление соединения из пула и
// разбор ответа сверх самого разговора, оставаясь заведомо меньше, чем пауза
// между повторами. Если бы запаса не было, разговор обрывал бы дренаж, и предел
// попытки не наблюдался бы ни в одном исходе.
//
// ОБЪЯВЛЕНА ОДНАЖДЫ НА ОБЕ ПОЛОСЫ (kacho#2490). Её применяет и дренаж
// компенсаций (`provider_compensation_wiring.go`), где терпение выводится из
// предела административного клиента. Второй запас об одном предмете разошёлся
// бы с этим молча — тем же способом, каким разошлись 5 с терпения и 10 с
// предела клиента до того, как вывод стал выводом.
const applyTimeoutHeadroom = 5 * time.Second

// buildInviteMailDrainer собирает дренаж очереди писем приглашения.
//
// Ошибка сборки ФАТАЛЬНА для старта: очередь без исполнителя означает, что
// намерения копятся, а письма не уходят — при этом всё выглядит работающим,
// потому что приглашение-то создаётся. Молчаливо поднятый сервис с мёртвым
// дренажом — ровно тот класс, который мы ловим в чужом коде.
//
// # СРОК ЖИЗНИ ЗАДАЧИ ВЫБИРАЕТ ВЫЗЫВАЮЩИЙ, И ЭТО ЧАСТЬ ФОРМЫ ВОЗВРАТА
//
// Возвращается `func(context.Context) error`, а не `func() error`: контекст —
// параметр задачи, а не величина, зашитая сборщиком. Прежняя форма позволяла
// сборщику взять `context.Background()`, и он его брал: `Drainer.Run` возвращает
// управление ТОЛЬКО по `ctx.Done()` (так сказано его собственной шапкой), а на
// неотменяемом контексте `Done()` не срабатывает никогда. Задача не
// возвращалась ⇒ `group.Wait()` в `runServe` не возвращался ⇒ процесс не выходил
// по сигналу вовсе, и его снимала среда по истечении окна мягкого гашения:
// посреди сессии с почтовым узлом, оставив строки заклеймёнными и не
// применёнными (kacho#2465).
//
// Теперь неотменяемый контекст здесь НЕВЫРАЗИМ by construction: сборщику
// неоткуда его взять, а корень отдаёт тот же сигнальный контекст, что и
// остальным своим задачам. При отмене отправитель закрывает соединение SMTP,
// а дренаж с отдельным коротким сроком записывает подтверждение или повтор.
func buildInviteMailDrainer(
	pool *pgxpool.Pool, cfg config.Config, obs clients.InviteMailObserver, logger *slog.Logger,
) (func(context.Context) error, error) {
	relay, err := buildMailRelay(cfg.InviteMail)
	if err != nil {
		return nil, err
	}

	drainerLogger := logger.With(slog.String("component", "invite_mail_drainer"))
	domain, _ := mailaddr.SenderDomain(relay.From)
	workerCfg := inviteMailDrainerConfig(cfg.InviteMail)
	d := maildelivery.New(invite_mail_outbox.NewDeliveryQueue(pool, workerCfg.MaxAttempts), domain,
		clients.NewInviteMailApplier(clients.NewInviteMailSender(relay), obs, drainerLogger),
		workerCfg, drainerLogger)

	return func(ctx context.Context) error {
		logger.Info("kaname invite mail drainer starting",
			"table", clients.InviteMailTable,
			"poll_interval", workerCfg.PollInterval,
			// Величины печатаются ОБЕ и порознь: слитые в одну строку, они
			// читались бы как одна настройка.
			"attempt_timeout", relay.AttemptTimeout,
			"max_attempts", cfg.InviteMail.MaxAttemptsOrDefault(),
			"relay_configured", cfg.InviteMail.RelayConfigured())
		return d.Run(ctx)
	}, nil
}

// inviteMailDrainerConfig собирает проводку дренажа из объявленных величин.
//
// ВЫНЕСЕНО ОТДЕЛЬНОЙ ФУНКЦИЕЙ РАДИ ПРОВЕРЯЕМОСТИ. Связь двух величин —
// «терпение дренажа строго больше предела попытки отправителя» — есть
// ТРЕБОВАНИЕ, а не пожелание: при обратном соотношении разговор обрывал бы
// ВСЕГДА дренаж, и предел отправителя не фигурировал бы ни в одном исходе, то
// есть величина была бы объявлена и не исполнялась бы никогда. Требование,
// живущее только в комментарии, проверить нечем; здесь его проверяет
// `Test_InviteMailDrainerConfig_PatienceOutlastsTheAttempt`.
func inviteMailDrainerConfig(cfg config.InviteMailConfig) maildelivery.Config {
	return maildelivery.Config{
		PollInterval: time.Second,
		// ЧИСЛО ПОВТОРОВ — величина объявления, не константа корня (MAIL-53).
		// Отдельная от предела времени на попытку.
		MaxAttempts: cfg.MaxAttemptsOrDefault(),
		// ТЕРПЕНИЕ ДРЕНАЖА ВЫВОДИТСЯ из предела попытки отправителя, а не
		// назначается рядом: два независимо выбранных числа разошлись бы молча.
		ApplyTimeout: cfg.AttemptTimeoutOrDefault() + applyTimeoutHeadroom,
	}
}

// buildMailRelay собирает величины исходящего соединения.
//
// Удостоверение читается ИЗ ОКРУЖЕНИЯ по объявленному ИМЕНИ, а не из карты
// настроек (Р6): карта читается шире секрета. Значение здесь не печатается и не
// возвращается наружу ни одним путём.
//
// НЕОБЪЯВЛЕННАЯ ПОЛОСА ЗДЕСЬ НЕ ОТКАЗ, и это решение, а не послабление. Отказ
// старта по факту необъявленной полосы — предмет стража рендера профиля и шага
// подстановки (Р4а, места С1 и С2), у которых есть доступ к объявлениям профиля;
// здесь его нет by construction. Что происходит вместо: отправитель на каждой
// попытке даёт исход `misconfigured` — громко, в журнал уровнем ошибки и в свою
// клетку счётчика, — а строка отравляется вместо вечного повтора. То есть
// ненастроенная полоса НАБЛЮДАЕМА, а не тиха; тихой она была бы, если бы дренаж
// не поднимался вовсе.
func buildMailRelay(cfg config.InviteMailConfig) (clients.MailRelay, error) {
	// АДРЕС РАЗБИРАЕТСЯ ТЕМ ЖЕ, ЧЕМ СУДИТ СТРАЖ СТАРТА, — и только им. До
	// транспорта доезжает `узел:порт`; посадку из схемы и имя из адреса
	// применяет этот разбор, а не транспорт вторым разбором с другим смыслом.
	var coord config.MailRelayCoordinate
	if cfg.RelayConfigured() {
		c, cerr := cfg.RelayCoordinate()
		if cerr != nil {
			return clients.MailRelay{}, fmt.Errorf("invite mail relay: %w", cerr)
		}
		coord = c
	}

	mode, err := clients.ParseMailTLSMode(cfg.TLSModeName())
	if err != nil {
		return clients.MailRelay{}, fmt.Errorf("invite mail relay: %w", err)
	}

	var roots *x509.CertPool
	if cfg.CABundleFile != "" {
		pem, rerr := os.ReadFile(cfg.CABundleFile)
		if rerr != nil {
			return clients.MailRelay{}, fmt.Errorf(
				"invite mail relay: read trust anchor %s: %w", cfg.CABundleFile, rerr)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return clients.MailRelay{}, fmt.Errorf(
				"invite mail relay: trust anchor %s carries no certificate — a bundle that "+
					"parses to nothing reads as configured and verifies nothing", cfg.CABundleFile)
		}
	}

	// ИМЯ ПОЛЬЗОВАТЕЛЯ — один источник: адрес формы URI либо окружение.
	// Оба сразу отвергает страж старта, поэтому здесь выбора нет.
	username := coord.Username
	if username == "" {
		username = valueFromEnvName(cfg.UsernameEnv)
	}

	return clients.MailRelay{
		Addr:     coord.HostPort,
		From:     cfg.From,
		FromName: cfg.FromName,
		Username: username,
		Password: valueFromEnvName(cfg.PasswordEnv),
		// ПРЕДЕЛ ВРЕМЕНИ НА ПОПЫТКУ — величина объявления (MAIL-32), отдельная
		// от числа повторов.
		AttemptTimeout: cfg.AttemptTimeoutOrDefault(),
		TLSMode:        mode,
		RootCAs:        roots,
		LoginURL:       cfg.LoginURL,
	}, nil
}

// valueFromEnvName читает значение по ОБЪЯВЛЕННОМУ имени переменной окружения.
// Пустое имя означает «удостоверение не объявлено», а не «пустое удостоверение»:
// половину пары ловит страж старта и сам отправитель ОДНИМ предикатом.
func valueFromEnvName(name string) string {
	if name == "" {
		return ""
	}
	return os.Getenv(name)
}

// startInviteMailBackstop observes the queue and removes delivered rows.
// The delivery worker plans retries itself using database time and its claim.
func startInviteMailBackstop(
	ctx context.Context, pool *pgxpool.Pool, cfg config.Config,
	rec *metrics.OutboxRecorder, logger *slog.Logger,
) error {
	// РАЗЛОЖЕНИЯ ПО НАПРАВЛЕНИЮ ЗДЕСЬ НЕТ И БЫТЬ НЕ МОЖЕТ: у потока одно
	// направление — отправка. Обратной половины («разотправить письмо») не
	// существует by construction, поэтому разложение разложило бы очередь на неё
	// саму и на пустоту. Предмет вынесен записью в ведомости
	// `outboxDirectionSplitExempt`, где перечень видов события машинно сверяется
	// со словарём, закрытым миграцией, — и тот же гейт покраснеет, если очередь
	// получит второе направление.
	col := outboxmetrics.NewCollector(pool, rec, outboxmetrics.CollectorConfig{
		Table:       clients.InviteMailTable,
		MaxAttempts: cfg.InviteMail.MaxAttemptsOrDefault(),
		Interval:    15 * time.Second,
	})
	// Исход скана — через единственного производителя (kacho#2062).
	go col.Run(ctx, metrics.OutboxScanObserver(rec, clients.InviteMailTable, logger,
		"invite mail outbox metrics scan failed"))

	// УБОРКА ДОСТАВЛЕННЫХ. Строка пишется на каждое приглашение, то есть темп
	// задаёт арендатор, а снятия строк не было бы ни на одном пути: рост был бы
	// монотонным и вечным. Общий уборщик платформы применим ровно потому, что у
	// очереди есть ключ партиции; недоставленную строку он не снимает НИ ПРИ
	// КАКОМ возрасте — у отравленной отметки доставки нет by construction.
	if _, err := outbox.StartQueueRetentionSweep(
		ctx, pool,
		outbox.QueueRetentionConfig{
			Table:           clients.InviteMailTable,
			PartitionColumn: invite_mail_outbox.DeliveryPartitionColumn,
		},
		retention.DefaultConfig(),
		logger.With(slog.String("component", "invite_mail_retention_sweep")),
	); err != nil {
		return fmt.Errorf("invite mail delivered-row sweep: %w", err)
	}

	logger.Info("invite mail backstop started (metrics + sweep)",
		"table", clients.InviteMailTable)
	return nil
}
