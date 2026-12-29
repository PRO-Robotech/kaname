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

type roleCreateTraceKey struct{}

// roleCreateTrace records the last phase and classified outcome of each
// completed transaction attempt. It retains no request or database text.
type roleCreateTrace struct {
	attempts [authorityEntryAttempts]roleCreateAttempt
	count    int
	started  time.Time
}

type roleCreateAttempt struct {
	Phase     string `json:"phase"`
	SQLState  string `json:"sqlstate"`
	Source    string `json:"source"`
	ElapsedNS int64  `json:"elapsed_ns"`
}

func roleCreateTraceFromContext(ctx context.Context) *roleCreateTrace {
	trace, _ := ctx.Value(roleCreateTraceKey{}).(*roleCreateTrace)
	return trace
}

func (t *roleCreateTrace) begin() {
	t.started = time.Now()
	t.attempts[t.count].Phase = "acquire-connection"
	t.count++
}

func noteRoleCreatePhase(ctx context.Context, phase string) {
	if trace := roleCreateTraceFromContext(ctx); trace != nil {
		trace.attempts[trace.count-1].Phase = phase
	}
}

func (t *roleCreateTrace) finish(err error) {
	attempt := &t.attempts[t.count-1]
	attempt.ElapsedNS = time.Since(t.started).Nanoseconds()
	attempt.SQLState, attempt.Source = classifyRoleCreateAttempt(err)
}

func (t *roleCreateTrace) report(ctx context.Context, err error) {
	var exhausted preparedAttemptsExhausted
	if errors.As(err, &exhausted) {
		slog.WarnContext(ctx, "role create exhausted transaction attempts", "attempts", t.attempts[:t.count])
	}
}

func classifyRoleCreateAttempt(err error) (sqlstate, source string) {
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
			switch failure.Message {
			case "Gen1 role definition scope differs from discovery":
				return "40001", "definition-scope-changed-since-discovery"
			case "Gen1 role binding population differs from discovery":
				return "40001", "binding-population-changed-since-discovery"
			case "Gen1 role policy population or final clock changed":
				return "40001", "policy-or-clock-changed"
			case "Gen1 role binding root clock was not refreshed":
				return "40001", "binding-root-not-refreshed"
			case "Gen1 role projection handoff is busy", "Gen1 role projection row busy":
				return "40001", "projection-busy"
			case "Gen1 role definition scope is busy":
				return "40001", "definition-scope-busy"
			case "Gen1 role definition scope changed", "Gen1 role or scope changed after reservation":
				return "40001", "definition-scope-changed"
			case "Gen1 role output reservation busy":
				return "40001", "output-reservation-busy"
			case "Gen1 role audit slot busy":
				return "40001", "audit-slot-busy"
			case "Gen1 role reconcile slot busy":
				return "40001", "reconcile-slot-busy"
			case "binding stage changed", "Gen1 role binding population changed after reservation":
				return "40001", "binding-stage-changed"
			case "Gen1 role key reservation busy":
				return "40001", "role-key-busy"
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
