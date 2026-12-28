// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"
)

func TestOperationLiveTransferRequiresBothStandbysAndExactSuccessor(t *testing.T) {
	seal := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	epoch := pgtype.UUID{Bytes: [16]byte{2}, Valid: true}
	floor := "A/FFFFF000"
	boundary := "B/10"
	receipt := &operationTransferReceipt{
		scope: operationTransferScope{Epoch: epoch.String(), Binding: "test-binding"},
		source: operationTransferPrimary{
			Timeline: "00000001", Address: "192.0.2.1", Port: 5432, StartedAt: time.Unix(100, 0),
		},
		flushLSN: &floor, liveSwitchover: true, sourceObserved: time.Unix(150, 0),
	}
	state := operationTransferState{
		scope: receipt.scope, timeline: receipt.source.Timeline, seal: seal, responseReview: true, now: receipt.sourceObserved,
		live: operationTransferPrimary{
			Timeline: "00000002", Address: "192.0.2.2", Port: 5432, StartedAt: time.Unix(120, 0),
		},
	}
	selected := operationLiveStandby{
		Address: state.live.Address, Port: state.live.Port, StartedAt: state.live.StartedAt.UnixMicro(), Replay: boundary,
	}
	other := operationLiveStandby{Address: "192.0.2.3", Port: 5432, StartedAt: time.Unix(140, 0).UnixMicro(), Replay: "B/11"}
	sourceProof, err := makeOperationLiveSourceProof(seal, receipt, boundary)
	require.NoError(t, err)
	selectedProof, err := makeOperationLiveStandbyProof(seal, receipt, sourceProof, boundary, selected)
	require.NoError(t, err)
	otherProof, err := makeOperationLiveStandbyProof(seal, receipt, sourceProof, boundary, other)
	require.NoError(t, err)

	r := operationLiveTransferRequest{seal: seal, sourceProof: sourceProof, selectedProof: selectedProof, otherProof: otherProof}
	require.NoError(t, validateOperationTransferTarget(state, receipt, seal))
	behind := state
	behind.now = state.now.Add(-time.Microsecond)
	require.ErrorIs(t, validateOperationTransferTarget(behind, receipt, seal), errOperationTransferState)
	changedClock := *receipt
	changedClock.sourceObserved = receipt.sourceObserved.Add(-time.Microsecond)
	_, err = validateOperationLiveSourceProof(seal, &changedClock, sourceProof)
	require.ErrorIs(t, err, errOperationLiveProof)
	got, err := r.validateStandbyProofs(state, receipt)
	require.NoError(t, err)
	require.Equal(t, boundary, got)

	for _, tc := range []struct {
		name            string
		selected, other string
	}{
		{name: "missing second", selected: selectedProof},
		{name: "repeated first", selected: selectedProof, other: selectedProof},
		{name: "different successor", selected: otherProof, other: selectedProof},
		{name: "changed token", selected: selectedProof, other: otherProof + "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := r
			changed.selectedProof, changed.otherProof = tc.selected, tc.other
			_, err := changed.validateStandbyProofs(state, receipt)
			require.ErrorIs(t, err, errOperationLiveProof)
		})
	}

	restarted := state
	restarted.live.StartedAt = restarted.live.StartedAt.Add(time.Second)
	_, err = r.validateStandbyProofs(restarted, receipt)
	require.ErrorIs(t, err, errOperationLiveProof)

	other.StartedAt = selected.StartedAt
	samePostmaster, err := makeOperationLiveStandbyProof(seal, receipt, sourceProof, boundary, other)
	require.NoError(t, err)
	mismatch := r
	mismatch.otherProof = samePostmaster
	_, err = mismatch.validateStandbyProofs(state, receipt)
	require.ErrorIs(t, err, errOperationLiveProof)

	mismatch = r
	mismatch.sourceProof, err = makeOperationLiveSourceProof(seal, receipt, "B/11")
	require.NoError(t, err)
	_, err = mismatch.validateStandbyProofs(state, receipt)
	require.ErrorIs(t, err, errOperationLiveProof)

	_, err = validateOperationLiveSourceProof(epoch, receipt, sourceProof)
	require.ErrorIs(t, err, errOperationLiveProof)
	different := *receipt
	different.scope.Epoch = seal.String()
	_, err = validateOperationLiveSourceProof(seal, &different, sourceProof)
	require.ErrorIs(t, err, errOperationLiveProof)
	different = *receipt
	different.liveSwitchover = false
	_, err = validateOperationLiveSourceProof(seal, &different, sourceProof)
	require.ErrorIs(t, err, errOperationLiveProof)

	_, err = makeOperationLiveSourceProof(seal, receipt, floor)
	require.ErrorIs(t, err, errOperationTransferWAL)
	selected.Replay = floor
	_, err = makeOperationLiveStandbyProof(seal, receipt, sourceProof, boundary, selected)
	require.ErrorIs(t, err, errOperationLiveProof)
}

func TestOperationLiveTransferRejectsRestartAndLegacyReview(t *testing.T) {
	seal := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	source := operationTransferPrimary{
		Timeline: "00000001", Address: "192.0.2.1", Port: 5432, StartedAt: time.Unix(100, 0),
	}
	state := operationTransferState{
		live: source, timeline: source.Timeline, seal: seal, responseReview: true, now: time.Unix(120, 0),
	}
	receipt := &operationTransferReceipt{scope: state.scope, source: source, liveSwitchover: true}
	require.NoError(t, validateOperationLiveSource(state, receipt, seal))
	restarted := state
	restarted.live.StartedAt = restarted.live.StartedAt.Add(time.Second)
	require.ErrorIs(t, validateOperationLiveSource(restarted, receipt, seal), errOperationTransferState)
	renumbered := state
	renumbered.live.Address = "192.0.2.3"
	require.ErrorIs(t, validateOperationLiveSource(renumbered, receipt, seal), errOperationTransferState)

	for _, modes := range [][2]string{{"source", "live/source"}, {"target", "live/target/proofs"}} {
		for _, index := range []int{0, 1} {
			issued, err := operationTransferReview(modes[index], seal, state, receipt, "", true)
			require.NoError(t, err)
			_, err = operationTransferReview(modes[1-index], seal, state, receipt, issued, false)
			require.ErrorIs(t, err, errOperationTransferReview)
		}
	}
}

type operationTransferReceiptModeTx struct {
	pgx.Tx
	live bool
}

func (tx operationTransferReceiptModeTx) QueryRow(context.Context, string, ...any) pgx.Row {
	return tx
}

func (tx operationTransferReceiptModeTx) Scan(dest ...any) error {
	*dest[len(dest)-1].(*bool) = tx.live
	return nil
}

func TestOperationTransferReceiptModesAreExclusive(t *testing.T) {
	ctx := context.Background()
	seal := pgtype.UUID{Bytes: [16]byte{1}, Valid: true}
	isolated := operationTransferReceiptModeTx{}
	live := operationTransferReceiptModeTx{live: true}
	_, err := readOperationTransferReceipt(ctx, isolated, seal)
	require.NoError(t, err)
	_, err = readOperationTransferReceiptWithMode(ctx, live, seal, true)
	require.NoError(t, err)
	_, err = readOperationTransferReceipt(ctx, live, seal)
	require.ErrorIs(t, err, errOperationTransferState)
	_, err = readOperationTransferReceiptWithMode(ctx, isolated, seal, true)
	require.ErrorIs(t, err, errOperationTransferState)
}

func TestOperationLiveTransferRequiresOwnerFlagsAndProofsBeforeConnecting(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"legacy seal still requires isolation", []string{"seal"}, "--writers-isolated"},
		{"legacy rejects live flag", []string{"seal", "--confirm-planned-switchover"}, "unknown flag"},
		{"live rejects legacy flag", []string{"live", "seal", "--writers-isolated"}, "unknown flag"},
		{"live rejects restart override", []string{"live", "seal", "--confirm-source-continuity"}, "unknown flag"},
		{"live seal needs owner", []string{"live", "seal"}, "--confirm-planned-switchover"},
		{"live seal needs review", []string{"live", "seal", "--confirm-planned-switchover"}, errOperationTransferReview.Error()},
		{"live standby needs source proof", []string{"live", "verify-standby"}, errOperationLiveProof.Error()},
		{"live target needs both proofs", []string{"live", "inspect-target", "--source-proof", "fixture", "--selected-standby-proof", "fixture"}, errOperationLiveProof.Error()},
		{"live activate needs rejoined source", []string{"live", "activate", "--confirm-sole-successor"}, "--confirm-source-fenced-and-rejoined"},
		{"live activate needs sole successor", []string{"live", "activate", "--confirm-source-fenced-and-rejoined"}, "--confirm-sole-successor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newOperationWriterCmd(&rootOptions{dialect: defaultDialect}, nil)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			args := append([]string{"transfer", "--seal", "10000000-0000-0000-0000-000000000001", "--binding", strings.Repeat("a", 64)}, tc.args...)
			cmd.SetArgs(args)
			require.ErrorContains(t, cmd.Execute(), tc.want)
		})
	}
}

func TestOperationLiveTransferEndpointKeepsTLSHostVerification(t *testing.T) {
	const address = "192.0.2.10"
	const host = "example-pg-rw.example.svc"
	const dsn = "host=" + host + " user=fixture dbname=fixture passfile=/dev/null "
	config, err := operationLiveTransferConnConfig(dsn+"sslmode=verify-full", address)
	require.NoError(t, err)
	require.Equal(t, host, config.TLSConfig.ServerName)
	require.False(t, config.TLSConfig.InsecureSkipVerify)
	target, err := config.LookupFunc(context.Background(), host)
	require.NoError(t, err)
	require.Equal(t, []string{address}, target)
	_, err = config.LookupFunc(context.Background(), "other.example.svc")
	require.ErrorIs(t, err, errOperationLiveEndpoint)
	for _, mode := range []string{"disable", "prefer", "require", "verify-ca"} {
		_, err := operationLiveTransferConnConfig(dsn+"sslmode="+mode, address)
		require.ErrorIs(t, err, errOperationLiveEndpoint)
	}
	_, err = operationLiveTransferConnConfig("host="+host+",other.example.svc user=fixture dbname=fixture passfile=/dev/null sslmode=verify-full", address)
	require.ErrorIs(t, err, errOperationLiveEndpoint)
	_, err = operationLiveTransferConnConfig(dsn+"sslmode=verify-full", "other.example.svc")
	require.ErrorIs(t, err, errOperationLiveEndpoint)
}
