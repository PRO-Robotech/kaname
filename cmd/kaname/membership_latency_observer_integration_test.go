// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type membershipLatencyObservationKind uint8

const (
	membershipLatencyObserveA membershipLatencyObservationKind = iota
	membershipLatencyObserveB
	membershipLatencyObserveCommit
)

type membershipLatencyObservation struct {
	kind              membershipLatencyObservationKind
	replica           int
	started, finished time.Time
	code              codes.Code
	operation         string
	err               error
	terminal          bool
}

type membershipLatencyObserver struct {
	delay time.Duration
	read  func(context.Context) membershipLatencyObservation
}

// Each stream gets one outstanding request and at most one start per poll
// period. Stop scheduling separately from canceling the RPC context so a
// successful measurement can drain the actual outcomes of in-flight probes.
func runMembershipLatencyObservers(ctx context.Context, period time.Duration, readers ...membershipLatencyObserver) (
	func(), <-chan membershipLatencyObservation,
) {
	scheduling, stop := context.WithCancel(ctx)
	results := make(chan membershipLatencyObservation, len(readers))
	var running sync.WaitGroup
	for _, reader := range readers {
		running.Go(func() {
			timer := time.NewTimer(reader.delay)
			defer timer.Stop()
			for {
				select {
				case <-scheduling.Done():
					return
				case <-timer.C:
				}
				if scheduling.Err() != nil {
					return
				}
				started := time.Now()
				observation := reader.read(ctx)
				observation.started, observation.finished = started, time.Now()
				results <- observation
				if observation.terminal {
					return
				}
				timer.Reset(time.Until(started.Add(period)))
			}
		})
	}
	go func() {
		running.Wait()
		close(results)
	}()
	return stop, results
}

func TestMembershipLatencyObserversAdvanceAndDrainIndependently(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	release := make(chan struct{})
	waiting := make(chan struct{}, 2)
	blocked := func(kind membershipLatencyObservationKind, code codes.Code) membershipLatencyObserver {
		return membershipLatencyObserver{read: func(ctx context.Context) membershipLatencyObservation {
			waiting <- struct{}{}
			select {
			case <-ctx.Done():
				return membershipLatencyObservation{kind: kind, code: codes.Canceled, terminal: true}
			case <-release:
				return membershipLatencyObservation{kind: kind, code: code, terminal: true}
			}
		}}
	}
	probe := func(kind membershipLatencyObservationKind, replica int, code codes.Code) membershipLatencyObserver {
		return membershipLatencyObserver{read: func(context.Context) membershipLatencyObservation {
			return membershipLatencyObservation{kind: kind, replica: replica, code: code, terminal: true}
		}}
	}
	stop, events := runMembershipLatencyObservers(ctx, time.Hour,
		blocked(membershipLatencyObserveB, codes.Unavailable),
		blocked(membershipLatencyObserveCommit, codes.OK),
		probe(membershipLatencyObserveA, 0, codes.NotFound),
		probe(membershipLatencyObserveA, 1, codes.NotFound),
		probe(membershipLatencyObserveB, 1, codes.OK))
	defer func() {
		stop()
		cancel()
		for range events {
		}
	}()
	for range 2 {
		select {
		case <-waiting:
		case <-ctx.Done():
			t.Fatal("blocked observers did not start")
		}
	}
	type stream struct {
		kind    membershipLatencyObservationKind
		replica int
	}
	independent := make(map[stream]codes.Code)
	for range 3 {
		select {
		case observation := <-events:
			independent[stream{observation.kind, observation.replica}] = observation.code
		case <-ctx.Done():
			t.Fatal("an observer waited on the other replica or on commit")
		}
	}
	require.Equal(t, map[stream]codes.Code{
		{membershipLatencyObserveA, 0}: codes.NotFound,
		{membershipLatencyObserveA, 1}: codes.NotFound,
		{membershipLatencyObserveB, 1}: codes.OK,
	}, independent)

	stop()
	close(release)
	got := make(map[membershipLatencyObservationKind]codes.Code)
	for observation := range events {
		got[observation.kind] = observation.code
	}
	require.Equal(t, map[membershipLatencyObservationKind]codes.Code{
		membershipLatencyObserveB:      codes.Unavailable,
		membershipLatencyObserveCommit: codes.OK,
	}, got)
}

func TestMembershipLatencyGapKeepsTimingOfSameRequest(t *testing.T) {
	var r membershipLatencyReplica
	require.False(t, r.countAProbe(100, 90, 100))
	require.True(t, r.countAProbe(220, 30, 100))
	require.False(t, r.countAProbe(285, 60, 100))
	require.True(t, r.countAProbe(395, 108, 100))
	require.Equal(t, 2, r.ProbeGaps)
	require.EqualValues(t, 120, r.MaxProbeGapNS)
	require.EqualValues(t, 108, r.MaxARPCTimeNS)
	require.Equal(t, []membershipLatencyProbeGap{
		{ReplyNS: 220, IdleNS: 90, RPCNS: 30},
		{ReplyNS: 395, IdleNS: 2, RPCNS: 108},
	}, r.GapDetails)
}

func TestMembershipLatencyNeedsCommonDenialWindowAndPositiveB(t *testing.T) {
	second := time.Second.Nanoseconds()
	receipt := second
	sample := membershipLatencySample{
		Witness: "test-witness", CommitUpperNS: second, CommitReceiptNS: &receipt,
		Replicas: [2]membershipLatencyReplica{
			{FirstDenialNS: second, LastDenialNS: 6 * second, LastBSuccessStartedNS: 7 * second},
			{FirstDenialNS: 2 * second, LastDenialNS: 7 * second, LastBSuccessStartedNS: 7 * second},
		},
	}
	require.False(t, sample.sustainedFor(5*time.Second), "nonoverlapping portions of A cannot be joined")
	sample.Replicas[0].LastDenialNS = 7 * second
	sample.Replicas[1].LastBSuccessStartedNS = 6 * second
	require.False(t, sample.sustainedFor(5*time.Second), "both B controls must reach the end of the A window")
	sample.Replicas[1].LastBSuccessStartedNS = 7 * second
	require.True(t, sample.sustainedFor(5*time.Second))
}
