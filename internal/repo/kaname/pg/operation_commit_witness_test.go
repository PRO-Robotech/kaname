// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOperationCommitWitnessContinuity(t *testing.T) {
	expected := operationCommitWitness{
		xid: "4294967344", authority: "same-origin-epoch-attachment", tuples: "operation-and-admission",
		writer: "(00000008,100.123456)", generation: "delivery-generation",
	}
	require.True(t, expected.confirms(expected))
	successor := expected
	successor.writer = "(0000000B,190.123456)"
	successor.previousWriter = expected.writer
	require.True(t, successor.confirms(expected))
	require.False(t, expected.confirms(successor))

	for _, invalid := range []struct {
		name   string
		change func(*operationCommitWitness)
	}{
		{"unapproved", func(w *operationCommitWitness) { w.previousWriter = "" }},
		{"other-source", func(w *operationCommitWitness) { w.previousWriter = "(00000009,100.123456)" }},
		{"restarted-source", func(w *operationCommitWitness) { w.previousWriter = "(00000008,100.123457)" }},
		{"same-timeline-restart", func(w *operationCommitWitness) {
			w.writer = "(00000008,100.123457)"
			w.previousWriter = ""
		}},
		{"missing-target", func(w *operationCommitWitness) { w.writer = "" }},
		{"other-generation", func(w *operationCommitWitness) { w.generation += "-next" }},
		{"other-writer", func(w *operationCommitWitness) { w.authority += "-next" }},
		{"different-xid8", func(w *operationCommitWitness) { w.xid = "48" }},
		{"changed-rows", func(w *operationCommitWitness) { w.tuples += "-rewrite" }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			got := successor
			invalid.change(&got)
			require.False(t, got.confirms(expected))
		})
	}
}
