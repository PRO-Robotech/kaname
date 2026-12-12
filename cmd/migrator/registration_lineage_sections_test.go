// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestRegistrationRollbackGuardFollowsGooseDownDirective(t *testing.T) {
	const forward = "--+goose UP\nSELECT '-- +goose Down';\n"
	const downDirective = "--+goose dOwN\n"
	const rollback = "DELETE FROM registrations;\n"
	const guard = "\nSELECT kaname.registration_lineage_assert_unused('creator');\n"
	source := registrationHistoryFS{FS: fstest.MapFS{
		creatorMigration: {Data: []byte(forward + downDirective + rollback)},
	}}
	file, err := fs.ReadFile(source, creatorMigration)
	require.NoError(t, err)
	require.Equal(t, forward+downDirective+guard+rollback, string(file))
}
