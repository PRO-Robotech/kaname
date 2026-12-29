// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"time"
)

type RegistrationPhase uint8

const (
	RegistrationPasswordHash RegistrationPhase = iota
	RegistrationSourceWindow
	RegistrationSharedClock
	RegistrationOpen
	RegistrationTicket
	RegistrationPoolBegin
	RegistrationParallelEntry
	RegistrationGlobalEntry
	RegistrationEntryRollback
	RegistrationApply
	RegistrationBootstrapPrepare
	RegistrationSeal
	RegistrationCommit
	RegistrationCleanup
)

var registrationPhaseNames = [...]string{
	RegistrationPasswordHash:     "password_hash",
	RegistrationSourceWindow:     "source_window",
	RegistrationSharedClock:      "shared_clock",
	RegistrationOpen:             "open",
	RegistrationTicket:           "ticket",
	RegistrationPoolBegin:        "pool_and_begin",
	RegistrationParallelEntry:    "parallel_entry",
	RegistrationGlobalEntry:      "global_entry",
	RegistrationEntryRollback:    "entry_rollback",
	RegistrationApply:            "apply",
	RegistrationBootstrapPrepare: "bootstrap_prepare",
	RegistrationSeal:             "seal",
	RegistrationCommit:           "commit",
	RegistrationCleanup:          "cleanup",
}

type RegistrationCommitResult string

const (
	RegistrationCommitAcknowledged RegistrationCommitResult = "acknowledged"
	RegistrationCommitRejected     RegistrationCommitResult = "rejected"
	RegistrationCommitUnconfirmed  RegistrationCommitResult = "unconfirmed"
)

type registrationAttemptTiming struct {
	ElapsedNS    int64                    `json:"elapsed_ns"`
	PhasesNS     map[string]int64         `json:"phases_ns"`
	P10R1        int                      `json:"p10r1"`
	CommitResult RegistrationCommitResult `json:"commit_result,omitempty"`
}

// RegistrationTiming describes one application request. Measurements stay on
// the request goroutine, and the diagnostic contains only durations, counts and
// closed labels. Missing phases are absent even when other phases measured zero.
type RegistrationTiming struct {
	PreparationNS map[string]int64            `json:"preparation_ns"`
	AttemptCount  int                         `json:"attempt_count"`
	Attempts      []registrationAttemptTiming `json:"attempts"`
	current       *registrationAttemptTiming
}

type registrationTimingKey struct{}

func WithRegistrationTiming(ctx context.Context) (context.Context, *RegistrationTiming) {
	timing := &RegistrationTiming{PreparationNS: make(map[string]int64), Attempts: make([]registrationAttemptTiming, 0, 3)}
	return context.WithValue(ctx, registrationTimingKey{}, timing), timing
}

func registrationTimingFromContext(ctx context.Context) *RegistrationTiming {
	timing, _ := ctx.Value(registrationTimingKey{}).(*RegistrationTiming)
	return timing
}

func MeasureRegistrationAttempt(ctx context.Context) func() {
	timing := registrationTimingFromContext(ctx)
	if timing == nil {
		return ignoreRegistrationTiming
	}
	timing.AttemptCount++
	// Bound each log entry independently of the writer's retry policy.
	if len(timing.Attempts) == cap(timing.Attempts) {
		return ignoreRegistrationTiming
	}
	started := time.Now()
	timing.Attempts = append(timing.Attempts, registrationAttemptTiming{PhasesNS: make(map[string]int64)})
	attempt := &timing.Attempts[len(timing.Attempts)-1]
	timing.current = attempt
	return func() {
		attempt.ElapsedNS = time.Since(started).Nanoseconds()
		timing.current = nil
	}
}

func MeasureRegistrationPhase(ctx context.Context, phase RegistrationPhase) func() {
	timing := registrationTimingFromContext(ctx)
	if timing == nil || int(phase) >= len(registrationPhaseNames) {
		return ignoreRegistrationTiming
	}
	phases := timing.PreparationNS
	if phase >= RegistrationOpen {
		if timing.current == nil {
			return ignoreRegistrationTiming
		}
		phases = timing.current.PhasesNS
	}
	started := time.Now()
	name := registrationPhaseNames[phase]
	return func() { phases[name] += time.Since(started).Nanoseconds() }
}

func NoteRegistrationP10R1(ctx context.Context) {
	if timing := registrationTimingFromContext(ctx); timing != nil && timing.current != nil {
		timing.current.P10R1++
	}
}

func NoteRegistrationCommit(ctx context.Context, result RegistrationCommitResult) {
	if timing := registrationTimingFromContext(ctx); timing != nil && timing.current != nil {
		timing.current.CommitResult = result
	}
}

func (t *RegistrationTiming) LastCommitUnconfirmed() bool {
	n := len(t.Attempts)
	return n > 0 && n == t.AttemptCount && t.Attempts[n-1].CommitResult == RegistrationCommitUnconfirmed
}

func ignoreRegistrationTiming() {}
