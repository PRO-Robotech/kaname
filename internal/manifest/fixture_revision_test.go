// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package manifest

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
)

func TestMigratedFixturesDeclareRevision(t *testing.T) {
	// Действующие фикстуры, в которых до kaname#906 не было номера редакции.
	for _, path := range []string{
		"testdata/probemod.children-fixture.yaml",
		"testdata/vpc.delegation-fixture.yaml",
		"testdata/vpc.long-forms-fixture.yaml",
		"testdata/vpc.nested-access-label-fixture.yaml",
		"testdata/vpc.resources-fixture.yaml",
		"testdata/vpc.seed-fixture.yaml",
		"../moduleseedparity/testdata/owner-manifest.yaml",
	} {
		t.Run(path, func(t *testing.T) {
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			current, err := Load(data, RequireRevision())
			require.NoError(t, err)
			revision, declared := current.Revision()
			require.True(t, declared)
			require.Equal(t, int64(1), revision)

			original, err := publicreadfixture.WithoutRevision(data)
			require.NoError(t, err)
			_, err = Load(original, RequireRevision())
			require.ErrorIs(t, err, ErrRevisionRequired)
			legacy, err := Load(original)
			require.NoError(t, err)
			_, declared = legacy.Revision()
			require.False(t, declared)
			require.NotEqual(t, legacy.Digest(), current.Digest())

			// Сравниваем весь результат загрузки без метаданных редакции.
			withoutEdition := *current
			withoutEdition.revision = 0
			withoutEdition.revisionDeclared = false
			withoutEdition.digest = legacy.Digest()
			require.Equal(t, *legacy, withoutEdition)
		})
	}
}
