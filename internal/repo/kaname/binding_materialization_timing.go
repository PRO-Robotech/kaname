// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"log/slog"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

type bindingMaterializationLoggerKey struct{}
type bindingPostCommitTimingKey struct{}

// BindingPostCommitTiming is a value carried only by the direct forward pass.
type BindingPostCommitTiming struct {
	ScheduledNS int64
	StartedNS   int64
	ReceiptNS   int64
}

type bindingPostCommitTiming struct {
	id     domain.AccessBindingID
	timing BindingPostCommitTiming
}

func WithBindingPostCommitTiming(ctx context.Context, id domain.AccessBindingID, timing BindingPostCommitTiming) context.Context {
	return context.WithValue(ctx, bindingPostCommitTimingKey{}, bindingPostCommitTiming{id: id, timing: timing})
}

func BindingPostCommitTimingFromContext(ctx context.Context, id domain.AccessBindingID) (BindingPostCommitTiming, bool) {
	value, ok := ctx.Value(bindingPostCommitTimingKey{}).(bindingPostCommitTiming)
	return value.timing, ok && value.id == id
}

// WithBindingMaterializationLogger enables staged timing for a reconciler
// invocation, including whichever catalog generation performs it.
func WithBindingMaterializationLogger(ctx context.Context, logger *slog.Logger) context.Context {
	if logger == nil {
		return ctx
	}
	return context.WithValue(ctx, bindingMaterializationLoggerKey{}, logger)
}

func BindingMaterializationLoggerFromContext(ctx context.Context) *slog.Logger {
	logger, _ := ctx.Value(bindingMaterializationLoggerKey{}).(*slog.Logger)
	return logger
}
