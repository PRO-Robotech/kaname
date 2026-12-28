// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"
)

func TestOperationTransferKeepsApprovalOnTheExactWriter(t *testing.T) {
	seal := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	epoch := pgtype.UUID{Bytes: [16]byte{2}, Valid: true}
	sourceStarted := time.Unix(100, 0)
	targetStarted := time.Unix(200, 0)
	source := operationTransferState{
		scope:    operationTransferScope{Epoch: epoch.String()},
		live:     operationTransferPrimary{Timeline: "00000001", StartedAt: sourceStarted},
		timeline: "00000001", leased: true, approvedEpoch: epoch,
	}
	require.NoError(t, validateOperationTransferSource(source, nil, seal))
	require.ErrorIs(t, validateOperationTransferTarget(source, nil, seal), errOperationTransferWAL)

	source.seal = seal
	source.leased = false
	source.responseReview = true
	source.approvedEpoch = pgtype.UUID{}
	receipt := &operationTransferReceipt{
		scope: source.scope, source: source.live,
	}
	require.NoError(t, validateOperationTransferSource(source, receipt, seal))

	standby := source
	standby.live.Timeline = ""
	require.ErrorIs(t, validateOperationTransferStandby(standby, receipt, seal), errOperationTransferWAL)
	promoted := source
	promoted.live.Timeline = "00000002"
	promoted.live.StartedAt = targetStarted
	require.ErrorIs(t, validateOperationTransferTarget(promoted, receipt, seal), errOperationTransferWAL)
	boundary := "A/42"
	receipt.flushLSN = &boundary
	require.NoError(t, validateOperationTransferStandby(standby, receipt, seal))
	require.ErrorIs(t, validateOperationTransferStandby(source, receipt, seal), errOperationTransferWAL)
	require.ErrorIs(t, validateOperationTransferTarget(source, receipt, seal), errOperationTransferWAL)
	require.ErrorIs(t, validateOperationTransferSource(promoted, receipt, seal), errOperationTransferState)
	require.NoError(t, validateOperationTransferTarget(promoted, receipt, seal))

	differentOrigin := promoted
	differentOrigin.scope.Instance = "restored-origin"
	require.ErrorIs(t, validateOperationTransferTarget(differentOrigin, receipt, seal), errOperationTransferWAL)
	receipt.targetTimeline = &promoted.live.Timeline
	receipt.targetStarted = &targetStarted
	require.ErrorIs(t, validateOperationTransferStandby(standby, receipt, seal), errOperationTransferWAL)
	require.ErrorIs(t, validateOperationTransferTarget(promoted, receipt, seal), errOperationTransferState)
	promoted.timeline = promoted.live.Timeline
	promoted.seal = pgtype.UUID{}
	promoted.approvedEpoch = epoch
	promoted.leased = true
	promoted.responseReview = false
	require.NoError(t, validateOperationTransferTarget(promoted, receipt, seal))
	promoted.live.StartedAt = targetStarted.Add(time.Second)
	require.ErrorIs(t, validateOperationTransferTarget(promoted, receipt, seal), errOperationTransferState)
	status, err := operationTransferStatus(promoted, receipt, seal)
	require.NoError(t, err)
	require.Equal(t, "activated", status)
	promoted.scope.Generation = "another generation"
	_, err = operationTransferStatus(promoted, receipt, seal)
	require.ErrorIs(t, err, errOperationTransferState)
}

func TestOperationTransferReviewBindsPhaseScopeAndBoundary(t *testing.T) {
	seal := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	state := operationTransferState{
		scope: operationTransferScope{Ledger: "ledger", Binding: "installation"},
		live:  operationTransferPrimary{Timeline: "00000002", StartedAt: time.Unix(200, 0)},
		now:   time.Unix(300, 0),
	}
	boundary := "A/42"
	receipt := &operationTransferReceipt{
		source: operationTransferPrimary{Timeline: "00000001", StartedAt: time.Unix(100, 0)}, flushLSN: &boundary,
	}
	review, err := operationTransferReview("target", seal, state, receipt, "", true)
	require.NoError(t, err)
	_, err = operationTransferReview("target", seal, state, receipt, review, false)
	require.NoError(t, err)
	_, err = operationTransferReview("source", seal, state, nil, review, false)
	require.ErrorIs(t, err, errOperationTransferReview)

	changed := state
	changed.scope.Ledger = "different ledger"
	_, err = operationTransferReview("target", seal, changed, receipt, review, false)
	require.ErrorIs(t, err, errOperationTransferReview)
	changed = state
	changed.now = changed.now.Add(operationTransferReviewTTL + time.Second)
	_, err = operationTransferReview("target", seal, changed, receipt, review, false)
	require.ErrorIs(t, err, errOperationTransferReview)
	boundary = "A/43"
	_, err = operationTransferReview("target", seal, state, receipt, review, false)
	require.ErrorIs(t, err, errOperationTransferReview)
}

func TestOperationTransferSourceRecoveryRequiresFreshReviewAndExactEndpoint(t *testing.T) {
	seal := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	source := operationTransferState{
		live: operationTransferPrimary{
			Timeline: "00000001", Address: "192.0.2.10", Port: 5432, StartedAt: time.Unix(100, 0),
		},
		timeline: "00000001", seal: seal, responseReview: true, now: time.Unix(125, 0),
	}
	receipt := &operationTransferReceipt{scope: source.scope, source: source.live}
	oldReview, err := operationTransferReview("source", seal, source, nil, "", true)
	require.NoError(t, err)
	restarted := source
	restarted.live.StartedAt = time.Unix(130, 0)
	restarted.now = time.Unix(140, 0)
	require.ErrorIs(t, validateOperationTransferSource(restarted, receipt, seal), errOperationTransferState)
	status, err := operationTransferStatus(restarted, receipt, seal)
	require.NoError(t, err)
	require.Equal(t, "sealed awaiting-wal-boundary", status)
	require.NoError(t, validateOperationTransferSourceRecovery(restarted, receipt, seal))
	_, err = operationTransferReview("source-recovery", seal, restarted, receipt, oldReview, false)
	require.ErrorIs(t, err, errOperationTransferReview)
	review, err := operationTransferReview("source-recovery", seal, restarted, receipt, "", true)
	require.NoError(t, err)
	_, err = operationTransferReview("source-recovery", seal, restarted, receipt, review, false)
	require.NoError(t, err)

	moved := restarted
	moved.live.Address = "192.0.2.11"
	require.ErrorIs(t, validateOperationTransferSourceRecovery(moved, receipt, seal), errOperationTransferState)
	status, err = operationTransferStatus(moved, receipt, seal)
	require.NoError(t, err)
	require.Equal(t, "sealed awaiting-wal-boundary", status)

	boundary := "A/42"
	receipt.flushLSN = &boundary
	require.ErrorIs(t, validateOperationTransferSourceRecovery(restarted, receipt, seal), errOperationTransferState)
	status, err = operationTransferStatus(restarted, receipt, seal)
	require.NoError(t, err)
	require.Equal(t, "sealed A/42", status)
}
