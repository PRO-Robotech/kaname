// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package audiencepolicy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/audiencepolicy"
)

func TestResolveSingle_ExplicitAndUnambiguousNarrowing(t *testing.T) {
	t.Parallel()

	t.Run("singleton effective set allows omitting audience", func(t *testing.T) {
		got, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1", "aud-2"},
			Declared: []string{"aud-1"},
			Subject:  "saoc_1",
		}, "")
		require.NoError(t, err)
		require.Equal(t, "aud-1", got)
	})

	t.Run("singleton intersection allows omitting audience even if declared has extra outside landing", func(t *testing.T) {
		got, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1", "aud-2"},
			Declared: []string{"aud-1", "aud-outside"},
			Subject:  "saoc_1",
		}, "")
		require.NoError(t, err)
		require.Equal(t, "aud-1", got)
	})

	t.Run("multiple effective audiences require explicit audience", func(t *testing.T) {
		_, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1", "aud-2", "aud-3"},
			Declared: []string{"aud-1", "aud-2"},
			Subject:  "saoc_1",
		}, "")
		require.ErrorIs(t, err, audiencepolicy.ErrAmbiguousTarget)
	})

	t.Run("explicit audience inside intersection succeeds", func(t *testing.T) {
		got, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1", "aud-2", "aud-3"},
			Declared: []string{"aud-1", "aud-2"},
			Subject:  "saoc_1",
		}, "aud-2")
		require.NoError(t, err)
		require.Equal(t, "aud-2", got)
	})

	t.Run("explicit audience in landing but outside declared fails with ErrOutsideDeclared", func(t *testing.T) {
		_, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1", "aud-2", "aud-3"},
			Declared: []string{"aud-1", "aud-2"},
			Subject:  "saoc_1",
		}, "aud-3")
		require.ErrorIs(t, err, audiencepolicy.ErrOutsideDeclared)
	})

	t.Run("explicit audience outside landing fails with ErrOutsideLanding", func(t *testing.T) {
		_, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1", "aud-2"},
			Declared: []string{"aud-1", "aud-2"},
			Subject:  "saoc_1",
		}, "aud-unknown")
		require.ErrorIs(t, err, audiencepolicy.ErrOutsideLanding)
	})

	t.Run("disjoint landing and declared fails with ErrNarrowingDisjoint", func(t *testing.T) {
		_, err := audiencepolicy.ResolveSingle(audiencepolicy.Scope{
			Landing:  []string{"aud-1"},
			Declared: []string{"aud-2"},
			Subject:  "saoc_1",
		}, "aud-2")
		require.ErrorIs(t, err, audiencepolicy.ErrNarrowingDisjoint)
	})
}
