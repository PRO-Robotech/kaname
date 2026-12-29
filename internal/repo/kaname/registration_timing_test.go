// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegistrationTimingBoundsAttemptDetails(t *testing.T) {
	ctx, timing := WithRegistrationTiming(t.Context())
	for range 5 {
		finish := MeasureRegistrationAttempt(ctx)
		MeasureRegistrationPhase(ctx, RegistrationGlobalEntry)()
		NoteRegistrationP10R1(ctx)
		finish()
	}
	require.Equal(t, 5, timing.AttemptCount)
	require.Len(t, timing.Attempts, 3)
	for _, attempt := range timing.Attempts {
		require.Contains(t, attempt.PhasesNS, "global_entry")
		require.NotContains(t, attempt.PhasesNS, "commit")
		require.Equal(t, 1, attempt.P10R1)
	}
}
