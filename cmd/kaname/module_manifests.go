// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/manifest"
)

// module_manifests.go — манифесты модулей ЧИТАЮТСЯ НА СТАРТЕ (задача kacho#1875).
//
// # Зачем это здесь
//
// Ручка, объявленная и никем не читаемая, есть МЁРТВЫЙ СТРАЖ: служба
// поднимается, называя себя настроенной, и отделывается одним предупреждением
// (`00-kacho-core` ban #16, класс `AuthMode`). Отличать надо не «поле есть» от
// «поля нет», а «значение меняет исход старта» от «не меняет» — поэтому каталог
// доставки читается здесь, до приёма трафика, и его состояние решает, поднимется
// ли служба.
//
// # Что этот путь НЕ делает
//
// Он ничего не ПИШЕТ. Прочитанные манифесты он отдаёт вызывающему, а применяет
// их соседний путь (`module_catalog_apply.go`, задача kacho#1034): чтение доставки и
// запись каталога — разные предметы с разными отказами, и слив их в одну функцию,
// мы получили бы отказ, по которому нельзя сказать, сорвана доставка или отвергла
// база.
//
// # Почему манифесты ВОЗВРАЩАЮТСЯ, а не читаются вторым проходом
//
// Обход и так их разбирает; прежде результат разбора выбрасывался, и применителю
// пришлось бы читать каталог доставки заново — то есть завести второе место об
// одном предмете, которое разошлось бы с первым молча (читатель прочитал одно,
// применитель применил другое).
//
// # Порядок относительно стража паритета
//
// Чтение стоит ПЕРЕД стражем паритета каталога намеренно: манифест и есть та
// опорная сторона, на которую страж переезжает (`kacho#1861`). Сорванная доставка
// обязана называться своим именем ДО того, как о расхождении заговорит страж, —
// иначе оператор прочтёт отказ доставки как расхождение каталога и пойдёт чинить
// не то.

// loadDeliveredManifests читает каталог доставки, печатает перепись осмотренного
// — ВСЕГДА, независимо от исхода, — и отдаёт РАЗОБРАННЫЕ манифесты применителю.
//
// Перепись без исхода и исход без переписи одинаково негодны: первая не говорит,
// пускать ли, второй не отличает «прочитано ноль» от «находок ноль».
//
// Пустой перечень возвращается ровно в одном законном состоянии — доставка
// посадкой не объявлена. Состояние «объявлена и сорвана» до вызывающего доходит
// ОШИБКОЙ, а не пустым перечнем: иначе применителю пришлось бы различать их
// самому, а различить их ему нечем.
func loadDeliveredManifests(logger *slog.Logger, cfg config.ManifestsConfig) ([]*manifest.Manifest, []manifest.DeliveredDocument, error) {
	if cfg.Dir == "" {
		// Молчать об этом нельзя: доставка, не объявленная посадкой, снаружи
		// неотличима от доставки, объявленной и сорванной. Страж старта уже
		// отверг бы сочетание «опираемся и не назвали каталог», поэтому сюда
		// доходит только осознанное «доставки нет».
		logger.Info("доставка манифестов модулей не объявлена посадкой",
			slog.Bool("required", cfg.Required),
			slog.String("knob", "manifests.dir"))
		return nil, nil, nil
	}

	documents, report, err := modulecatalog.LoadDelivery(cfg.Dir, cfg.Contract)
	logger.Info("перепись доставки манифестов модулей",
		slog.String("dir", cfg.Dir),
		slog.Bool("required", cfg.Required),
		slog.Int("paths_seen", report.PathsSeen),
		slog.Int("dirs_skipped", report.DirsSkipped),
		slog.Int("manifests_read", report.ManifestsRead),
		slog.Int("findings", len(report.Findings)),
		// Чем была таблица типов для этого чтения. «Находок ноль» и «владение
		// не охранялось» — РАЗНЫЕ утверждения о доставке, и различить их
		// оператору нечем, если перепись об этом молчит.
		slog.String("type_table", report.Referent.String()),
		slog.Any("modules", report.Modules()))
	if err != nil {
		field := "manifests"
		if len(report.InputViolations) > 0 {
			field = report.InputViolations[0]
		}
		// Преобразованный отказ журналируется; наружу сохраняется исходный manifest error.
		_ = failInstallation(logger, "preflight", field, "", "", 0, status.Error(codes.InvalidArgument, "invalid manifest delivery"))
		return nil, nil, fmt.Errorf("доставка манифестов модулей: %w", err)
	}
	return report.Manifests, documents, nil
}
