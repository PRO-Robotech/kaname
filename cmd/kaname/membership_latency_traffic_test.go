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

type membershipLatencyLoadCounts struct {
	Offered                int64          `json:"offered"`
	Sent                   int64          `json:"sent"`
	Succeeded              int64          `json:"succeeded"`
	Dropped                int64          `json:"dropped"`
	SchedulerDropped       int64          `json:"scheduler_dropped"`
	MissedSlotDropped      int64          `json:"missed_slot_dropped"`
	DispatchDelayedDropped int64          `json:"dispatch_delayed_dropped"`
	StoppedDropped         int64          `json:"stopped_dropped"`
	CapacityDropped        int64          `json:"capacity_dropped"`
	Failed                 int64          `json:"failed"`
	ErrorCodes             map[string]int `json:"error_codes,omitempty"`
	MaxDispatchLagNS       int64          `json:"max_dispatch_lag_ns"`
	TotalRPCNS             int64          `json:"total_rpc_ns"`
	MaxRPCNS               int64          `json:"max_rpc_ns"`
}

func (c *membershipLatencyLoadCounts) add(other membershipLatencyLoadCounts) {
	c.Offered += other.Offered
	c.Sent += other.Sent
	c.Succeeded += other.Succeeded
	c.Dropped += other.Dropped
	c.SchedulerDropped += other.SchedulerDropped
	c.MissedSlotDropped += other.MissedSlotDropped
	c.DispatchDelayedDropped += other.DispatchDelayedDropped
	c.StoppedDropped += other.StoppedDropped
	c.CapacityDropped += other.CapacityDropped
	c.Failed += other.Failed
	if len(other.ErrorCodes) > 0 && c.ErrorCodes == nil {
		c.ErrorCodes = make(map[string]int, len(other.ErrorCodes))
	}
	for code, count := range other.ErrorCodes {
		c.ErrorCodes[code] += count
	}
	c.MaxDispatchLagNS = max(c.MaxDispatchLagNS, other.MaxDispatchLagNS)
	c.TotalRPCNS += other.TotalRPCNS
	c.MaxRPCNS = max(c.MaxRPCNS, other.MaxRPCNS)
}

type membershipLatencyLoad struct {
	membershipLatencyLoadCounts
	Replicas [2]membershipLatencyLoadCounts `json:"replicas"`
	ActiveNS int64                          `json:"active_ns"`
	WarmupNS int64                          `json:"warmup_ns"`
	DrainNS  int64                          `json:"drain_ns"`
}

func (l *membershipLatencyLoad) add(other membershipLatencyLoad) {
	l.membershipLatencyLoadCounts.add(other.membershipLatencyLoadCounts)
	for i, replica := range other.Replicas {
		l.Replicas[i].add(replica)
	}
	l.ActiveNS += other.ActiveNS
	l.WarmupNS += other.WarmupNS
	l.DrainNS += other.DrainNS
}

type membershipLatencyWindow struct {
	membershipLatencyLoad
	FirstSample  int   `json:"first_sample"`
	Ready        bool  `json:"ready_before_baseline"`
	PeriodNS     int64 `json:"period_ns"`
	ForegroundNS int64 `json:"foreground_ns"`
}

func (w membershipLatencyWindow) balanced() bool {
	if w.PeriodNS <= 0 {
		return false
	}
	scheduled := w.ActiveNS / w.PeriodNS
	for i, c := range w.Replicas {
		// The first tick goes to replica zero, even when it is dropped.
		expected := (scheduled + int64(1-i)) / 2
		var failed int64
		for _, count := range c.ErrorCodes {
			failed += int64(count)
		}
		if c.Offered != expected || c.Offered != c.Sent+c.Dropped || c.Dropped != c.SchedulerDropped+c.CapacityDropped ||
			c.SchedulerDropped != c.MissedSlotDropped+c.DispatchDelayedDropped+c.StoppedDropped || c.Sent != c.Succeeded+c.Failed || c.Failed != failed {
			return false
		}
	}
	return true
}

func (w membershipLatencyWindow) profileMet() bool {
	return w.Ready && w.ForegroundNS > 0 && w.Dropped == 0 && w.Failed == 0 && w.balanced() &&
		w.WarmupNS >= time.Second.Nanoseconds() && w.ActiveNS >= w.WarmupNS+w.ForegroundNS &&
		w.Replicas[0].Succeeded > 0 && w.Replicas[1].Succeeded > 0
}

type membershipLatencyTraffic struct {
	started         time.Time
	period          time.Duration
	ready           chan struct{}
	stop            chan struct{}
	dispatchDecided chan struct{}
	done            chan struct{}
	slots           chan struct{}
	deadline        time.Time

	mu            sync.Mutex
	stopRequested time.Time
	ended         time.Time
	classified    int64
	load          membershipLatencyLoad
}

func (w *membershipLatencyWorld) startMembershipLatencyTraffic(ctx context.Context, bearer string,
	settings membershipLatencySettings,
) *membershipLatencyTraffic {
	if settings.reads == 0 {
		return nil
	}
	deadline, _ := ctx.Deadline()
	traffic := &membershipLatencyTraffic{
		started: time.Now(), period: time.Second / time.Duration(settings.reads), deadline: deadline,
		ready: make(chan struct{}), stop: make(chan struct{}), dispatchDecided: make(chan struct{}, 1),
		done: make(chan struct{}), slots: make(chan struct{}, settings.loadSlots),
	}
	go traffic.run(ctx, w.nodes, bearer, w.projectB, settings.rpcLimit)
	return traffic
}

func (t *membershipLatencyTraffic) waitReady(ctx context.Context, rpcLimit time.Duration) bool {
	if t == nil {
		return true
	}
	readyTimeout, cancel := context.WithTimeout(ctx, rpcLimit+2*t.period+time.Second)
	defer cancel()
	select {
	case <-readyTimeout.Done():
		return false
	case <-t.ready:
	}
	// Give the scheduler a full second at the selected rate before baseline reads.
	warmup := time.NewTimer(time.Until(t.started.Add(time.Second)))
	defer warmup.Stop()
	select {
	case <-readyTimeout.Done():
		return false
	case <-warmup.C:
		return readyTimeout.Err() == nil
	}
}

func (t *membershipLatencyTraffic) finish(foregroundEnd, foregroundStart time.Time, first int, ready bool) membershipLatencyWindow {
	if t == nil {
		return membershipLatencyWindow{}
	}
	t.mu.Lock()
	t.stopRequested = time.Now()
	t.mu.Unlock()
	close(t.stop)
	<-t.done
	load := t.load
	load.WarmupNS = min(foregroundStart.Sub(t.started).Nanoseconds(), load.ActiveNS)
	var foregroundNS int64
	if ready {
		foregroundNS = foregroundEnd.Sub(foregroundStart).Nanoseconds()
	}
	return membershipLatencyWindow{
		membershipLatencyLoad: load, FirstSample: first, Ready: ready, PeriodNS: t.period.Nanoseconds(), ForegroundNS: foregroundNS,
	}
}

func (t *membershipLatencyTraffic) endLocked(at time.Time) {
	if !t.ended.IsZero() {
		return
	}
	if !t.deadline.IsZero() && t.deadline.Before(at) {
		at = t.deadline
	}
	t.ended = at
}

// A slot starts on the wave's original time grid and ends at the next tick.
func (t *membershipLatencyTraffic) tickTime(tick int64) time.Time {
	return t.started.Add(time.Duration(tick) * t.period)
}

func (t *membershipLatencyTraffic) due(at time.Time) int64 {
	return int64(max(time.Duration(0), at.Sub(t.started)) / t.period)
}

func (t *membershipLatencyTraffic) schedulingTicks(at time.Time) (due, last int64, stopping bool) {
	due = t.due(at)
	if t.stopRequested.IsZero() {
		return due, due, false
	}
	return due, min(due, t.due(t.stopRequested)), true
}

func (t *membershipLatencyTraffic) deadlineReached(at time.Time) bool {
	return !t.deadline.IsZero() && !at.Before(t.deadline)
}

func (t *membershipLatencyTraffic) run(ctx context.Context, nodes [2]membershipLatencyNode, bearer, project string, limit time.Duration) {
	defer close(t.done)
	timer := time.NewTimer(time.Until(t.tickTime(1)))
	defer timer.Stop()
	var workers sync.WaitGroup
	var assigned int64
	stop := t.stop

	for {
		select {
		case <-ctx.Done():
		case <-stop:
			stop = nil
		case <-timer.C:
		case <-t.dispatchDecided:
		}

		t.mu.Lock()
		now := time.Now()
		if ctx.Err() != nil || t.deadlineReached(now) {
			t.endLocked(now)
			t.mu.Unlock()
			break
		}

		due, last, stopping := t.schedulingTicks(now)
		if last > assigned {
			// A stalled scheduler counts expired slots but dispatches only the current one.
			expired := last
			if last == due {
				expired--
			}
			t.dropTicks(assigned+1, expired, false)
			assigned = last
			if last == due {
				i := (last - 1) % int64(len(nodes))
				counts := &t.load.Replicas[i]
				counts.Offered++
				select {
				case t.slots <- struct{}{}:
					workers.Go(func() {
						defer func() { <-t.slots }()
						t.dispatch(ctx, nodes[i], last, bearer, project, limit)
					})
				default:
					counts.Dropped++
					counts.CapacityDropped++
					t.classified = last
				}
			}
		}

		// In an ordinary stop the slot in progress may start until its original
		// deadline. Any slot crossing while we stop remains part of offered load.
		if stopping && (t.classified >= last || due > last) {
			t.endLocked(now)
			t.mu.Unlock()
			break
		}
		next := t.tickTime(assigned + 1)
		t.mu.Unlock()
		timer.Reset(time.Until(next))
	}

	active := max(time.Duration(0), t.ended.Sub(t.started))
	t.mu.Lock()
	t.dropTicks(assigned+1, t.due(t.ended), true)
	t.load.ActiveNS = active.Nanoseconds()
	t.mu.Unlock()
	workers.Wait()

	t.load.DrainNS = time.Since(t.ended).Nanoseconds()
	for _, replica := range t.load.Replicas {
		t.load.membershipLatencyLoadCounts.add(replica)
	}
}

// dropTicks records an inclusive range that was never assigned to a worker.
// It is always called with mu held.
func (t *membershipLatencyTraffic) dropTicks(first, last int64, stopping bool) {
	for tick := first; tick <= last; tick++ {
		counts := &t.load.Replicas[(tick-1)%int64(len(t.load.Replicas))]
		counts.Offered++
		counts.Dropped++
		counts.SchedulerDropped++
		if stopping {
			counts.StoppedDropped++
		} else {
			counts.MissedSlotDropped++
		}
	}
}

// recordDispatch runs with mu held. Waking a stopping scheduler releases it
// as soon as the last slot is classified, without waiting for the RPC.
func (t *membershipLatencyTraffic) recordDispatch(tick int64, started time.Time, canceled bool) bool {
	t.classified = max(t.classified, tick)
	if !t.stopRequested.IsZero() {
		select {
		case t.dispatchDecided <- struct{}{}:
		default:
		}
	}
	counts := &t.load.Replicas[(tick-1)%int64(len(t.load.Replicas))]
	lag := started.Sub(t.tickTime(tick))
	if canceled || t.deadlineReached(started) {
		counts.StoppedDropped++
	} else if lag >= t.period {
		counts.DispatchDelayedDropped++
	} else if !t.ended.IsZero() {
		counts.StoppedDropped++
	} else {
		counts.Sent++
		counts.MaxDispatchLagNS = max(counts.MaxDispatchLagNS, lag.Nanoseconds())
		return true
	}
	counts.Dropped++
	counts.SchedulerDropped++
	return false
}

func (t *membershipLatencyTraffic) dispatch(ctx context.Context, node membershipLatencyNode, tick int64,
	bearer, project string, limit time.Duration,
) {
	t.mu.Lock()
	started := time.Now()
	sent := t.recordDispatch(tick, started, ctx.Err() != nil)
	t.mu.Unlock()
	if !sent {
		return
	}
	index := (tick - 1) % int64(len(t.load.Replicas))
	counts := &t.load.Replicas[index]
	code := getMembershipLatencyProject(ctx, node, bearer, project, limit)
	rpcNS := time.Since(started).Nanoseconds()
	t.mu.Lock()
	defer t.mu.Unlock()
	counts.TotalRPCNS += rpcNS
	counts.MaxRPCNS = max(counts.MaxRPCNS, rpcNS)
	if code != codes.OK {
		counts.Failed++
		recordMembershipProbeError(&counts.ErrorCodes, code)
		return
	}
	counts.Succeeded++
	if counts.Succeeded == 1 && t.load.Replicas[1-index].Succeeded > 0 {
		close(t.ready)
	}
}

func TestMembershipLatencyAbsoluteSchedulingTicks(t *testing.T) {
	traffic := &membershipLatencyTraffic{started: time.Unix(1, 0), period: 10 * time.Millisecond}
	require.Equal(t, traffic.started.Add(10*time.Millisecond), traffic.tickTime(1))
	due, last, stopping := traffic.schedulingTicks(traffic.started.Add(34 * time.Millisecond))
	require.EqualValues(t, 3, due)
	require.EqualValues(t, 3, last)
	require.False(t, stopping)
	traffic.dropTicks(1, due-1, false)
	require.EqualValues(t, 1, traffic.load.Replicas[0].MissedSlotDropped)
	require.EqualValues(t, 1, traffic.load.Replicas[1].MissedSlotDropped)
}

func TestMembershipLatencyOrdinaryStopKeepsDueSlotUntilItsBoundary(t *testing.T) {
	started := time.Unix(1, 0)
	traffic := &membershipLatencyTraffic{
		started: started, period: 10 * time.Millisecond, dispatchDecided: make(chan struct{}, 1),
		stopRequested: started.Add(21 * time.Millisecond),
	}
	due, last, stopping := traffic.schedulingTicks(started.Add(29 * time.Millisecond))
	require.True(t, stopping)
	require.EqualValues(t, 2, due)
	require.EqualValues(t, 2, last)
	require.True(t, traffic.recordDispatch(last, started.Add(29*time.Millisecond), false))
	require.EqualValues(t, 1, traffic.load.Replicas[1].Sent)
	require.EqualValues(t, 9*time.Millisecond, traffic.load.Replicas[1].MaxDispatchLagNS)
	require.Len(t, traffic.dispatchDecided, 1)

	due, last, stopping = traffic.schedulingTicks(started.Add(31 * time.Millisecond))
	require.True(t, stopping)
	require.EqualValues(t, 3, due)
	require.EqualValues(t, 2, last)
	traffic.dropTicks(last+1, due, true)
	require.EqualValues(t, 1, traffic.load.Replicas[0].Offered)
	require.EqualValues(t, 1, traffic.load.Replicas[0].StoppedDropped)
}

func TestMembershipLatencyClassifiesLateAndCanceledDispatch(t *testing.T) {
	started := time.Unix(1, 0)
	traffic := &membershipLatencyTraffic{started: started, period: 10 * time.Millisecond}
	require.False(t, traffic.recordDispatch(1, started.Add(20*time.Millisecond), false))
	require.False(t, traffic.recordDispatch(2, started.Add(21*time.Millisecond), true))
	require.EqualValues(t, 1, traffic.load.Replicas[0].DispatchDelayedDropped)
	require.EqualValues(t, 1, traffic.load.Replicas[1].StoppedDropped)
	require.EqualValues(t, 1, traffic.load.Replicas[0].SchedulerDropped)
	require.EqualValues(t, 1, traffic.load.Replicas[1].SchedulerDropped)
}

func TestMembershipLatencyAccountsForUnsentTail(t *testing.T) {
	traffic := &membershipLatencyTraffic{}
	traffic.load.Replicas[0] = membershipLatencyLoadCounts{Offered: 1, Sent: 1, Succeeded: 1}
	traffic.load.Replicas[1] = membershipLatencyLoadCounts{Offered: 1, Sent: 1, Succeeded: 1}
	traffic.dropTicks(3, 5, true)
	traffic.load.ActiveNS = (205 * time.Millisecond).Nanoseconds()
	window := membershipLatencyWindow{membershipLatencyLoad: traffic.load, PeriodNS: (40 * time.Millisecond).Nanoseconds()}
	require.True(t, window.balanced())
	require.EqualValues(t, 2, window.Replicas[0].StoppedDropped)
	require.EqualValues(t, 1, window.Replicas[1].StoppedDropped)
	window.ActiveNS = (240 * time.Millisecond).Nanoseconds()
	require.False(t, window.balanced(), "a missing tick at shutdown must invalidate the window")
}

func TestMembershipLatencyGapRestartsDenialWindow(t *testing.T) {
	replica := membershipLatencyReplica{FirstDenialNS: -1, LastDenialNS: -1}
	limit := time.Second.Nanoseconds()
	replica.recordAProbe(codes.NotFound, (100 * time.Millisecond).Nanoseconds(), 0, limit)
	replica.recordAProbe(codes.NotFound, (200 * time.Millisecond).Nanoseconds(), 0, limit)
	replica.recordAProbe(codes.NotFound, (1400 * time.Millisecond).Nanoseconds(), 0, limit)
	require.Equal(t, 1, replica.ProbeGaps)
	require.Equal(t, (1200 * time.Millisecond).Nanoseconds(), replica.MaxProbeGapNS)
	require.Equal(t, (1400 * time.Millisecond).Nanoseconds(), replica.FirstDenialNS)
	require.NotNil(t, replica.FirstObservedDenialNS)
	require.Equal(t, (100 * time.Millisecond).Nanoseconds(), *replica.FirstObservedDenialNS)
}
