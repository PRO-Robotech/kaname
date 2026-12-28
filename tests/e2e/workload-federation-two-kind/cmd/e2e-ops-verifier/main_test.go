// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestComputeCellStatsEnforcesCountTransportErrorsAndP99(t *testing.T) {
	lat := make([]time.Duration, 1000)
	for i := range lat {
		lat[i] = time.Duration(10+i%100) * time.Millisecond
	}
	ok := computeCellStats("binding_revoke", "direct_project_api", "normal", lat, 0, 1000, 5*time.Second)
	if !ok.Passed || ok.Count != 1000 || ok.TransportErrors != 0 || ok.P99Ms > 5000 {
		t.Fatalf("expected PASS cell stats, got %+v", ok)
	}

	withErr := computeCellStats("binding_revoke", "direct_project_api", "normal", lat, 1, 1000, 5*time.Second)
	if withErr.Passed {
		t.Fatalf("expected FAIL when transport_errors > 0, got %+v", withErr)
	}

	tooFew := computeCellStats("binding_revoke", "direct_project_api", "normal", lat[:999], 0, 1000, 5*time.Second)
	if tooFew.Passed {
		t.Fatalf("expected FAIL when count < 1000, got %+v", tooFew)
	}

	slow := make([]time.Duration, 1000)
	for i := range slow {
		slow[i] = 6 * time.Second
	}
	tooSlow := computeCellStats("binding_revoke", "open_stream", "peak", slow, 0, 1000, 5*time.Second)
	if tooSlow.Passed {
		t.Fatalf("expected FAIL when p99 > 5s, got %+v", tooSlow)
	}
}

func TestObserveE03RequiresSustainedPostCutoffDenial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	var observation e03Observation
	attempt := 0
	observeE03(ctx, commitEvidence{Earliest: start, Latest: start}, &observation, func(context.Context) (bool, error) {
		attempt++
		switch attempt {
		case 1:
			return false, errors.New("introspection unavailable")
		case 3:
			return true, nil
		default:
			return false, nil
		}
	})
	if attempt < 5 || observation.TransportErrors != 1 || observation.ConfirmedAt == nil || observation.FirstDeniedAt == nil ||
		!observation.FirstDeniedAt.After(observation.LastAllowedAt) || observation.ConfirmedAt.Sub(*observation.FirstDeniedAt) < e03ProbeInterval {
		t.Fatalf("expected a sustained post-allow denial and distinct transport error, attempts=%d observation=%+v", attempt, observation)
	}
}

func TestObserveE03DoesNotCreditDenialBeforeScheduledExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now().Add(time.Second)
	var observation e03Observation
	observeE03(ctx, commitEvidence{Earliest: start, Latest: start}, &observation, func(context.Context) (bool, error) {
		return false, nil
	})
	if observation.ConfirmedAt != nil || observation.Error == "" {
		t.Fatalf("expected missing measurement when only pre-expiry denials arrive, got %+v", observation)
	}
}

func TestComputeCellStatsReportsUpperTailForSmokeSamples(t *testing.T) {
	stats := computeCellStats("binding_revoke", "direct_project_api", "normal", []time.Duration{time.Second, 6 * time.Second}, 0, 2, 5*time.Second)
	if stats.Passed || stats.P99Ms != 6000 {
		t.Fatalf("expected the slower outlier in a two-sample p99, got %+v", stats)
	}
}
