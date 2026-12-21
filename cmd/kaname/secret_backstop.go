// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/anypb"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/secretsweep"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// secretSweepStore adapts the Postgres redactor to the use-case port. The port's
// types are declared by the caller, so the conversion lives here rather than
// letting the adapter's shape leak upwards.
type secretSweepStore struct{ inner *kanamepg.OpsResponseRedactor }

func (s secretSweepStore) SweepStrandedSecrets(ctx context.Context, spec secretsweep.Spec) (secretsweep.Result, error) {
	targets := make([]kanamepg.SecretSweepTarget, 0, len(spec.Targets))
	for _, t := range spec.Targets {
		targets = append(targets, kanamepg.SecretSweepTarget{ResponseType: t.ResponseType, Fields: t.Fields})
	}
	res, err := s.inner.SweepStrandedSecrets(ctx, kanamepg.SecretSweepSpec{
		Targets: targets, Settled: spec.Settled, Window: spec.Window, Limit: spec.Limit,
	})
	return secretsweep.Result{Scanned: res.Scanned, Redacted: res.Redacted}, err
}

// secretSweepWindow — how far back a sweep looks. The backstop covers a process
// restart, which is minutes; the bound is what keeps the cost of a sweep
// independent of the size of the operations table.
const secretSweepWindow = 24 * time.Hour

// secretSweepMargin preserves the existing settlement threshold for legacy
// rows. New issuances never rely on the sweeper for one-time delivery.
const secretSweepMargin = 2 * time.Minute

// secretSweepBatch — rows per response type per sweep.
const secretSweepBatch = 200

// startSecretBackstop clears old rows and provides a backstop against
// accidental writes. It does not define the visibility of operation reads.
func startSecretBackstop(ctx context.Context, pool *pgxpool.Pool, cfg config.Config, logger *slog.Logger) error {
	targets, err := secretSweepTargets()
	if err != nil {
		return fmt.Errorf("secret backstop: %w", err)
	}

	settled := cfg.AuthN.SAKeyRedactGrace
	if cfg.AuthN.UserTokenRedactGrace > settled {
		settled = cfg.AuthN.UserTokenRedactGrace
	}
	settled += secretSweepMargin

	sw := secretsweep.New(
		secretSweepStore{inner: kanamepg.NewOpsResponseRedactor(pool, "kaname")},
		secretsweep.Spec{
			Targets: targets,
			Settled: settled,
			Window:  secretSweepWindow,
			Limit:   secretSweepBatch,
		},
		0, // default interval
		logger.With(slog.String("component", "secret_backstop")),
	)
	go sw.Run(ctx)
	logger.Info("one-shot credential backstop started",
		"settled_after", settled.String(), "window", secretSweepWindow.String())
	return nil
}

// secretSweepTargets — ПЕРЕЧЕНЬ ПОДМЕТАЛЬЩИКА: тип ответа → поля-носители.
//
// Вынесен из тела построителя намеренно: перечень, который ВЫПИСЫВАЮТ,
// расходится с контрактом молча — и расходится в сторону «не называем», потому
// что не назвать проще. Поле, которого перечень не называет, подметальщик
// ПРОПУСКАЕТ, и таблица читается чистой навсегда; отсутствие записи при этом
// неотличимо от «поле проверено и чисто».
//
// Поэтому перечень обязан быть ЧИТАЕМ ГЕЙТОМ (`secret_bearing_ledger_test.go`):
// гейт берёт помеченные опцией контракта поля из ДЕСКРИПТОРОВ и требует, чтобы
// каждое, чьё сообщение названо ответом операции, стояло здесь.
//
// Обе меры держат РАЗНЫЕ свойства и держатся вместе: секрет не кладётся в тело
// при записи (конструкция того пути, который заводит фаза), а перечень
// подметальщика страхует ЛЮБОЙ путь, включая тот, что заведут завтра и который
// о конструкции знать не будет.
//
// Адреса типов ВЫВОДЯТСЯ из самих сообщений, а не выписываются строкой: сверка
// идёт по колонке `response_type`, и переименованное сообщение оставило бы
// подметальщика, не узнающего ничего и докладывающего о чистой таблице вечно.
// Гейт зовёт ЭТУ функцию — второй копии перечня у него нет.
func secretSweepTargets() ([]secretsweep.Target, error) {
	saKey, err := anypb.New(&iamv1.IssueSAKeyResponse{})
	if err != nil {
		return nil, fmt.Errorf("sa-key response type: %w", err)
	}
	userToken, err := anypb.New(&iamv1.IssueUserTokenResponse{})
	if err != nil {
		return nil, fmt.Errorf("user-token response type: %w", err)
	}
	interactiveClient, err := anypb.New(&iamv1.CreateInteractiveClientResponse{})
	if err != nil {
		return nil, fmt.Errorf("interactive-client response type: %w", err)
	}
	saKeyType, userTokenType, interactiveClientType := saKey.TypeUrl, userToken.TypeUrl, interactiveClient.TypeUrl
	return []secretsweep.Target{
		// У ответа машинного ключа названы ОБА написания: нынешний одноразовый
		// ключ и легаси-секрет, оставленный ради совместимости провода. Поле,
		// которого сообщение не несёт, пропускается.
		//
		// `secret` — базовый секрет (kacho#1142). В тело, записываемое в строку
		// операции, он не кладётся ВОВСЕ, поэтому подметать здесь нечего; запись
		// стоит как БЭКСТОП против будущего второго пути записи.
		{ResponseType: saKeyType, Fields: []string{"private_key_pem", "client_secret", "secret"}},
		{ResponseType: userTokenType, Fields: []string{"private_key_pem", "secret"}},
		// `client_secret` — секрет конфиденциального интерактивного клиента
		// (kaname#405). В тело строки операции он не кладётся ВОВСЕ — тело для
		// строки собирается без него, — поэтому подметать здесь нечего; запись
		// стоит как БЭКСТОП против будущего второго пути записи. Предел назван:
		// подметаются только строки, осевшие дольше льготы плюс запас
		// (`secretSweepMargin`) и моложе окна (`secretSweepWindow`).
		{ResponseType: interactiveClientType, Fields: []string{"client_secret"}},
	}, nil
}
