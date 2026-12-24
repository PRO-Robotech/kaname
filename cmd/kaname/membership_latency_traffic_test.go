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
	Offered          int64          `json:"offered"`
	Sent             int64          `json:"sent"`
	Succeeded        int64          `json:"succeeded"`
	Dropped          int64          `json:"dropped"`
	SchedulerDropped int64          `json:"scheduler_dropped"`
	CapacityDropped  int64          `json:"capacity_dropped"`
	Failed           int64          `json:"failed"`
	ErrorCodes       map[string]int `json:"error_codes,omitempty"`
	MaxDispatchLagNS int64          `json:"max_dispatch_lag_ns"`
	TotalRPCNS       int64          `json:"total_rpc_ns"`
	MaxRPCNS         int64          `json:"max_rpc_ns"`
}

func (c *membershipLatencyLoadCounts) add(other membershipLatencyLoadCounts) {
	c.Offered += other.Offered
	c.Sent += other.Sent
	c.Succeeded += other.Succeeded
	c.Dropped += other.Dropped
	c.SchedulerDropped += other.SchedulerDropped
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
			c.Sent != c.Succeeded+c.Failed || c.Failed != failed {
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
	started  time.Time
	period   time.Duration
	ready    chan struct{}
	stop     chan struct{}
	done     chan struct{}
	slots    chan struct{}
	deadline time.Time

	mu    sync.Mutex
	ended time.Time
	load  membershipLatencyLoad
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
		ready: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{}), slots: make(chan struct{}, settings.loadSlots),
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
	t.endLocked(time.Now())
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

func (t *membershipLatencyTraffic) run(ctx context.Context, nodes [2]membershipLatencyNode, bearer, project string, limit time.Duration) {
	defer close(t.done)
	ticker := time.NewTicker(t.period)
	defer ticker.Stop()
	var workers sync.WaitGroup
	var assigned int64
schedule:
	for {
		select {
		case <-ctx.Done():
			break schedule
		case <-t.stop:
			break schedule
		case <-ticker.C:
			t.mu.Lock()
			now := time.Now()
			if !t.ended.IsZero() || ctx.Err() != nil || (!t.deadline.IsZero() && !now.Before(t.deadline)) {
				t.mu.Unlock()
				break schedule
			}
			due := int64(now.Sub(t.started) / t.period)
			if due > assigned {
				// Missed schedule slots are observed losses. Never send a catch-up burst.
				t.missTicks(assigned+1, due-1)
				assigned = due
				i := (due - 1) % int64(len(nodes))
				counts := &t.load.Replicas[i]
				counts.Offered++
				select {
				case t.slots <- struct{}{}:
					workers.Add(1)
					go func(node membershipLatencyNode, index int64, scheduled time.Time) {
						defer workers.Done()
						defer func() { <-t.slots }()
						t.dispatch(ctx, node, index, scheduled, bearer, project, limit)
					}(nodes[i], i, t.started.Add(time.Duration(due)*t.period))
				default:
					counts.Dropped++
					counts.CapacityDropped++
				}
			}
			t.mu.Unlock()
		}
	}

	t.mu.Lock()
	t.endLocked(time.Now())
	active := max(time.Duration(0), t.ended.Sub(t.started))
	t.missTicks(assigned+1, int64(active/t.period))
	t.load.ActiveNS = active.Nanoseconds()
	t.mu.Unlock()
	workers.Wait()

	// All RPC results are available after the assigned workers drain.
	t.load.DrainNS = time.Since(t.ended).Nanoseconds()
	for _, replica := range t.load.Replicas {
		t.load.membershipLatencyLoadCounts.add(replica)
	}
}

// missTicks records the inclusive range of scheduled calls lost to the driver.
// It is always called with mu held.
func (t *membershipLatencyTraffic) missTicks(first, last int64) {
	for tick := first; tick <= last; tick++ {
		counts := &t.load.Replicas[(tick-1)%int64(len(t.load.Replicas))]
		counts.Offered++
		counts.Dropped++
		counts.SchedulerDropped++
	}
}

func (t *membershipLatencyTraffic) dispatch(ctx context.Context, node membershipLatencyNode, index int64,
	scheduled time.Time, bearer, project string, limit time.Duration,
) {
	t.mu.Lock()
	started := time.Now()
	counts := &t.load.Replicas[index]
	lag := started.Sub(scheduled)
	if !t.ended.IsZero() || ctx.Err() != nil || (!t.deadline.IsZero() && !started.Before(t.deadline)) || lag >= t.period {
		counts.Dropped++
		counts.SchedulerDropped++
		t.mu.Unlock()
		return
	}
	counts.Sent++
	counts.MaxDispatchLagNS = max(counts.MaxDispatchLagNS, lag.Nanoseconds())
	t.mu.Unlock()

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

func TestMembershipLatencyAccountsForUnsentTail(t *testing.T) {
	traffic := &membershipLatencyTraffic{}
	traffic.load.Replicas[0] = membershipLatencyLoadCounts{Offered: 1, Sent: 1, Succeeded: 1}
	traffic.load.Replicas[1] = membershipLatencyLoadCounts{Offered: 1, Sent: 1, Succeeded: 1}
	traffic.missTicks(3, 5)
	traffic.load.ActiveNS = (205 * time.Millisecond).Nanoseconds()
	window := membershipLatencyWindow{membershipLatencyLoad: traffic.load, PeriodNS: (40 * time.Millisecond).Nanoseconds()}
	require.True(t, window.balanced())
	require.EqualValues(t, 2, window.Replicas[0].SchedulerDropped)
	require.EqualValues(t, 1, window.Replicas[1].SchedulerDropped)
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
