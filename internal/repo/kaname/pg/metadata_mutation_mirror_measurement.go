// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type mirrorMetadataBudgetSnapshot struct{ rows, reads int }

func mirrorMetadataRemaining(budget *relverdict.AdministrativeReadBudget) mirrorMetadataBudgetSnapshot {
	return mirrorMetadataBudgetSnapshot{budget.RemainingRows(), budget.RemainingReads()}
}

func (start mirrorMetadataBudgetSnapshot) charged(phase string, end mirrorMetadataBudgetSnapshot) slog.Attr {
	return slog.Group(phase, slog.Int("rows", start.rows-end.rows), slog.Int("reads", start.reads-end.reads))
}

// The prepared executor shares the budget across retries. Phase checkpoints and
// carrier counts describe the committing attempt, and earlier charges stay in
// the operation totals.
type mirrorMetadataProofMeasurement struct {
	logger   *slog.Logger
	started  time.Time
	budget   *relverdict.AdministrativeReadBudget
	initial  mirrorMetadataBudgetSnapshot
	attempts int
	attempt  mirrorMetadataProofAttempt
}

type mirrorMetadataProofAttempt struct {
	protected                          bool
	initial, afterRR                   mirrorMetadataBudgetSnapshot
	beforeProof, afterProof            mirrorMetadataBudgetSnapshot
	afterPreparation                   mirrorMetadataBudgetSnapshot
	initialProtectedWork, rrCandidates int
	counts                             grantpolicy.MetadataGrantStats
	proofTime                          time.Duration
}

func (m *mirrorMetadataProofMeasurement) beginAttempt(budget *relverdict.AdministrativeReadBudget, work int) *mirrorMetadataProofAttempt {
	initial := mirrorMetadataRemaining(budget)
	if m.attempts == 0 {
		m.budget, m.initial = budget, initial
	}
	m.attempts++
	m.attempt = mirrorMetadataProofAttempt{initial: initial, initialProtectedWork: work}
	return &m.attempt
}

func (a *mirrorMetadataProofAttempt) authorize(ctx context.Context, grant *metadataGrantCapture, writer *semanticAuthorityWriteTx, actor domain.Subject) error {
	// The sealed RR capture already deduplicated the bindings by SourceID.
	a.rrCandidates = len(grant.bindings)
	a.beforeProof = mirrorMetadataRemaining(grant.source.budget)
	started := time.Now()
	err := grant.authorizeWithStats(ctx, writer, actor, &a.counts)
	a.proofTime = time.Since(started)
	a.afterProof = mirrorMetadataRemaining(grant.source.budget)
	return err
}

func (m *mirrorMetadataProofMeasurement) logBudgetRefused(ctx context.Context, operationID string, remainingProtectedWork int, cleanupFailed bool) {
	m.logger.LogAttrs(ctx, slog.LevelDebug, "mirror metadata proof budget refused",
		slog.String("operation_id", operationID),
		slog.Int("attempts", m.attempts),
		slog.Bool("cleanup_failed", cleanupFailed),
		slog.Int("protected_work_all_attempts", metadataProtectedWorkLimit-remainingProtectedWork),
		slog.Int64("writer_wall_ns", time.Since(m.started).Nanoseconds()),
		slog.Group("charged", m.initial.charged("all_attempts", mirrorMetadataRemaining(m.budget))),
	)
}

func (m *mirrorMetadataProofMeasurement) logCommitted(ctx context.Context, operationID string, remainingProtectedWork int) {
	a := m.attempt
	end := mirrorMetadataRemaining(m.budget)
	m.logger.LogAttrs(ctx, slog.LevelDebug, "protected mirror metadata proof committed",
		slog.String("operation_id", operationID),
		slog.Int("attempts", m.attempts),
		slog.Int("rr_candidate_bindings", a.rrCandidates),
		slog.Int("verified_bindings", a.counts.VerifiedBindings),
		slog.Int("completed_bindings", a.counts.CompletedBindings),
		slog.Int("changed_bindings", a.counts.ChangedBindings),
		slog.Int("recipient_pairs", a.counts.RecipientPairs),
		slog.Int("changed_recipient_pairs", a.counts.ChangedRecipientPairs),
		slog.Int("protected_work_all_attempts", metadataProtectedWorkLimit-remainingProtectedWork),
		slog.Int("protected_work_committed_attempt", a.initialProtectedWork-remainingProtectedWork),
		slog.Int64("grant_proof_ns", a.proofTime.Nanoseconds()),
		slog.Int64("writer_wall_ns", time.Since(m.started).Nanoseconds()),
		slog.Group("charged",
			m.initial.charged("all_attempts", end),
			m.initial.charged("earlier_attempts", a.initial),
			a.initial.charged("rr_stage", a.afterRR),
			a.afterRR.charged("rc_before_grant_proof", a.beforeProof),
			a.beforeProof.charged("grant_proof", a.afterProof),
			a.afterProof.charged("rc_after_grant_proof", a.afterPreparation),
			a.afterPreparation.charged("apply_commit", end),
		),
	)
}
