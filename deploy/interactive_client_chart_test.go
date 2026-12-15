// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChartRendersInteractiveClientAudiences(t *testing.T) {
	withoutPolicy := renderStandaloneChart(t, chartProfiles)
	require.Nil(t, at(renderedConfigTree(t, withoutPolicy), "authn", "interactive-client"))

	withPolicy := renderStandaloneChart(t, chartProfiles,
		"authn.interactiveClient.allowedAudiences[0]=https://first.example",
		"authn.interactiveClient.allowedAudiences[1]=https://second.example")
	require.Equal(t, []any{"https://first.example", "https://second.example"},
		at(renderedConfigTree(t, withPolicy), "authn", "interactive-client", "allowed-audiences"))
	require.NoError(t, renderedVerdict(t, readRenderedInput(t, withPolicy)))
}
