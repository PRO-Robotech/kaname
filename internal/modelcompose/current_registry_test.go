// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package modelcompose_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	"github.com/stretchr/testify/require"
)

func TestCompose_SC72_CurrentRegistry(t *testing.T) {
	load := func(name string) *manifest.Manifest {
		t.Helper()
		raw, err := publicreadfixture.WithRevision(sc70Fixture(t, name), 2)
		require.NoError(t, err)
		m, err := manifest.Load(raw)
		require.NoError(t, err)
		require.Len(t, m.Resources, 2)
		return m
	}
	prior, current := load(publicreadfixture.PriorEditionFile), load(publicreadfixture.NewEditionFile)
	require.NoError(t, modelcompose.RequireCurrentRegistry(current))
	text, report, err := modelcompose.Compose(authzmodel.DSL, []*manifest.Manifest{current})
	require.NoError(t, err)
	require.Empty(t, report.PriorEdition)
	require.Equal(t, authzmodel.DSL, text)
	for i, typ := range []string{"registry_registry", "registry_repository"} {
		t.Run(typ, func(t *testing.T) {
			require.Equal(t, typ, prior.Resources[i].ObjectType)
			// Each pinned block must be judged even if the other one is current.
			twin := load(publicreadfixture.NewEditionFile)
			twin.Resources[i] = prior.Resources[i]
			require.ErrorContains(t, modelcompose.RequireCurrentRegistry(twin), typ)
			other := load(publicreadfixture.NewEditionFile)
			require.NotEmpty(t, other.Resources[i].Notes)
			other.Resources[i].Notes[0].Text += " # unexpected"
			require.ErrorContains(t, modelcompose.RequireCurrentRegistry(other), typ)
		})
	}
}
