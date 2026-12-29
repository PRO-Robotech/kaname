// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"log/slog"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type preparedAttemptTraceKey struct{}

func preparedAttemptTraceFromContext(ctx context.Context) *preparedAttemptTrace {
	trace, _ := ctx.Value(preparedAttemptTraceKey{}).(*preparedAttemptTrace)
	return trace
}

const (
	roleCreateExhausted         = "role create exhausted transaction attempts"
	preparedAttemptAcquirePhase = "acquire-connection"
	preparedAttemptCommitPhase  = "commit"
)

// preparedAttemptTrace records the last phase and classified outcome of each
// completed transaction attempt. It retains no request or database text.
type preparedAttemptTrace struct {
	message  string
	classify func(error) (string, string)
	attempts [authorityEntryAttempts]preparedAttemptOutcome
	count    int
	started  time.Time
}

type preparedAttemptOutcome struct {
	Phase     string `json:"phase"`
	SQLState  string `json:"sqlstate"`
	Source    string `json:"source"`
	ElapsedNS int64  `json:"elapsed_ns"`
}

func (t *preparedAttemptTrace) begin() {
	t.started = time.Now()
	t.attempts[t.count].Phase = preparedAttemptAcquirePhase
	t.count++
}

func (t *preparedAttemptTrace) notePhase(phase string) {
	t.attempts[t.count-1].Phase = phase
}

func (t *preparedAttemptTrace) finish(err error) {
	attempt := &t.attempts[t.count-1]
	attempt.ElapsedNS = time.Since(t.started).Nanoseconds()
	attempt.SQLState, attempt.Source = t.classify(err)
}

func (t *preparedAttemptTrace) report(ctx context.Context, err error) {
	var exhausted preparedAttemptsExhausted
	if errors.As(err, &exhausted) {
		slog.WarnContext(ctx, t.message, "attempts", t.attempts[:t.count])
	}
}

func noteRoleCreatePhase(ctx context.Context, phase string) {
	if trace := preparedAttemptTraceFromContext(ctx); trace != nil && trace.message == roleCreateExhausted {
		trace.notePhase(phase)
	}
}

func classifyRoleCreateAttempt(err error) (sqlstate, source string) {
	return classifyPreparedCreateAttempt(err, roleCreateSerializationSource)
}

func classifyPreparedCreateAttempt(err error, serializationSource func(string) string) (sqlstate, source string) {
	switch {
	case err == nil:
		return "", "committed"
	case errors.Is(err, pgx.ErrTxCommitRollback):
		return "", "commit-rolled-back"
	case errors.Is(err, kaname.ErrAuthorityClassificationChanged):
		return "", "authority-classification-changed"
	}
	var failure *pgconn.PgError
	if errors.As(err, &failure) {
		switch failure.Code {
		case "40001":
			if source := policyFenceSerializationSource(err); source != "" {
				return "40001", source
			}
			if source := serializationSource(failure.Message); source != "" {
				return "40001", source
			}
			return "40001", "serialization-conflict"
		case "40P01":
			return "40P01", "deadlock"
		case "P1034":
			return "P1034", "authority-restart"
		}
	}
	if errors.Is(err, iamerr.ErrAborted) {
		return "", "aborted"
	}
	return "", "other"
}

func roleCreateSerializationSource(message string) string {
	switch message {
	case "Gen1 role definition scope differs from discovery":
		return "definition-scope-changed-since-discovery"
	case roleGen1StaleBindingPopulation:
		return "binding-population-changed-since-discovery"
	case "Gen1 role policy population or final clock changed":
		return "policy-or-clock-changed"
	case "Gen1 role binding root clock was not refreshed":
		return "binding-root-not-refreshed"
	case "Gen1 role projection handoff is busy", "Gen1 role projection row busy":
		return "projection-busy"
	case "Gen1 role definition scope is busy":
		return "definition-scope-busy"
	case "Gen1 role definition scope changed", "Gen1 role or scope changed after reservation":
		return "definition-scope-changed"
	case "Gen1 role output reservation busy":
		return "output-reservation-busy"
	case "Gen1 role audit slot busy":
		return "audit-slot-busy"
	case "Gen1 role reconcile slot busy":
		return "reconcile-slot-busy"
	case "binding stage changed", "Gen1 role binding population changed after reservation":
		return "binding-stage-changed"
	case "Gen1 role key reservation busy":
		return "role-key-busy"
	}
	return ""
}
