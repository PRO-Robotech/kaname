// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Этот маркер создаётся владельцем попытки лишь после bounded cleanup. Ошибка
// SQL сама по себе не разрешает запуск следующей TX с ещё занятой lease.
type resourceAttemptError struct {
	cause   error
	cleanup error
	retry   bool
}

func (e *resourceAttemptError) Error() string { return "resource decision attempt failed" }

func (e *resourceAttemptError) Unwrap() []error {
	causes := make([]error, 0, 2)
	if e.cause != nil {
		causes = append(causes, e.cause)
	}
	if e.cleanup != nil {
		causes = append(causes, e.cleanup)
	}
	return causes
}

func resourceRetryableSQL(err error) bool {
	if errors.Is(err, kaname.ErrAuthorityClassificationChanged) || errors.Is(err, iamerr.ErrAborted) || errors.Is(err, target_members.ErrMemberClockConflict) {
		return true
	}
	var pgerr *pgconn.PgError
	return errors.As(err, &pgerr) && (pgerr.Code == "40001" || pgerr.Code == "40P01" || pgerr.Code == "P1034" || pgerr.Code == "55P03")
}

// После Commit ErrTxClosed при Rollback не доказывает отсутствия commit.
// Повтор разрешён только для известного abort, включая сохранённый mapErr
// ErrAborted. Сетевая/неизвестная ошибка не повторяется вслепую.
func resourceFailedAttempt(cause, cleanup error, commitStarted bool) error {
	if cause == nil {
		return cleanup
	}
	if errors.Is(cleanup, pgx.ErrTxClosed) {
		cleanup = nil
	}
	retry := cleanup == nil && resourceRetryableSQL(cause)
	if commitStarted {
		var pgerr *pgconn.PgError
		knownAbort := errors.Is(cause, iamerr.ErrAborted) || errors.Is(cause, pgx.ErrTxCommitRollback) ||
			(errors.As(cause, &pgerr) && (pgerr.Code == "40001" || pgerr.Code == "40P01" || pgerr.Code == "P1034" || pgerr.Code == "55P03"))
		retry = cleanup == nil && knownAbort && (resourceRetryableSQL(cause) || errors.Is(cause, pgx.ErrTxCommitRollback))
	}
	return &resourceAttemptError{cause: cause, cleanup: cleanup, retry: retry}
}

func resourceRegistrationAttemptFailure(cause, cleanup error, commitStarted bool) error {
	// The direct mirror adapter returns the marker. The SQL-only registration
	// writers return the tagged driver error. Both must finish rollback first.
	if !commitStarted && cleanup == nil &&
		(errors.Is(cause, kaname.ErrIoriRegistrationRetired) || refusedByIoriRegistrationRetirement(cause)) {
		return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "%s", kaname.ErrIoriRegistrationRetired)
	}
	return resourceFailedAttempt(cause, cleanup, commitStarted)
}

// Один внешний budget включает stage, body и Commit. Callback private и
// принадлежит runner; API не получает его, открытый writer или retry-флаг.
func runResourceAttempts[T any](ctx context.Context, once func() (T, error)) (T, error) {
	var zero T
	if once == nil {
		return zero, kaname.ErrInvalidAuthorityFencePlan
	}
	var last error
	for attempt := 0; attempt < authorityEntryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		result, err := once()
		if err == nil {
			return result, nil
		}
		last = err
		var failed *resourceAttemptError
		if cancel := ctx.Err(); cancel != nil {
			if errors.As(err, &failed) && failed.cleanup != nil {
				return zero, errors.Join(cancel, err)
			}
			return zero, cancel
		}
		if !errors.As(err, &failed) || !failed.retry {
			return zero, err
		}
		if attempt+1 < authorityEntryAttempts {
			if err := shared.WaitSerializationRetry(ctx, failed.cause, attempt+1); err != nil {
				return zero, err
			}
		}
	}
	return zero, errors.Join(iamerr.ErrAborted, last)
}
