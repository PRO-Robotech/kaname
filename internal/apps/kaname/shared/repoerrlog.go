// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"fmt"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// LogMappedErr записывает серверную диагностику для Internal и Unavailable.
// Вызывающий задаёт имя операции и отображение ошибки в статус. Запись несёт
// имя операции, класс статуса, тип ошибки и доступный проверенный SQLSTATE.
// Текст цепочки может содержать данные арендатора и остаётся вне журнала.
func LogMappedErr(ctx context.Context, logger *slog.Logger, op string, err, gerr error) error {
	if err == nil || logger == nil {
		return gerr
	}

	code := status.Code(gerr)
	var level slog.Level
	var message string
	switch code {
	case codes.Internal:
		level, message = slog.LevelError, "repository call failed"
	case codes.Unavailable:
		level, message = slog.LevelWarn, "repository call unavailable"
	default:
		return gerr
	}

	attrs := []slog.Attr{
		slog.String("op", op),
		slog.String("grpc_code", code.String()),
		slog.String("err_type", fmt.Sprintf("%T", err)),
	}
	if sqlState := kanamerepo.RepoDiagnosticSQLState(err); sqlState != "" {
		attrs = append(attrs, slog.String("sqlstate", sqlState))
	}
	logger.LogAttrs(ctx, level, message, attrs...)
	return gerr
}
