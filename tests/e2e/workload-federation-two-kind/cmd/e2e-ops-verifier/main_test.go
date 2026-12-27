// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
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
