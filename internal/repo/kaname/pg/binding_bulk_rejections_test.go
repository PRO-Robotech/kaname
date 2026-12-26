// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import "testing"

func TestBindingRejectionLocksetBudgetBoundary(t *testing.T) {
	const batch = 2 * 683
	for reads := 0; reads <= 18; reads++ {
		for _, rows := range []int{batch - 1, batch, batch + 1} {
			want := reads >= 17 && rows >= batch+1
			if got := rejectionLocksetFits(batch, rows, reads); got != want {
				t.Fatalf("statement inventory with %d reads and %d rows left: got %t, want %t", reads, rows, got, want)
			}
		}
	}
	if rejectionLocksetFits(0, 100000, 4096) {
		t.Fatal("an empty capture must never select a statement inventory")
	}
}
