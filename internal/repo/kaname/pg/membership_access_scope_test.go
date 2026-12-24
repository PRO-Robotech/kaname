// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

// The ownership projection runs with the owner's narrow rights on the
// signed seat. Its only substitution is the canonical cluster singleton.
func TestMembershipAccessUsesDecisionScopeProjection(t *testing.T) {
	source, err := migrations.FS.ReadFile("20261224052500_membership_access_reader.sql")
	require.NoError(t, err)
	_, body, ok := strings.Cut(string(source), "RETURN QUERY SELECT paths.active,paths.account_id,paths.global FROM (")
	require.True(t, ok)
	got, _, ok := strings.Cut(body, "\n    ) paths ORDER BY paths.ordinal;")
	require.True(t, ok)
	require.Equal(t, strings.ReplaceAll(decisionScopeRows, "$3::text", "kaname.cluster_anchor()"), got)
	require.Contains(t, string(source), "cardinality(kinds) NOT BETWEEN 1 AND 256")
	require.Equal(t, 256, kaname.MaxCanonicalSourcePage)
}
