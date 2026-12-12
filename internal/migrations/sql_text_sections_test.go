// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMigrationSectionDirectivesFollowGoose(t *testing.T) {
	for _, tc := range []struct {
		name, up, down, newline string
	}{
		{"canonical", "-- +goose Up", "-- +goose Down", "\n"},
		{"case and whitespace", "-- +goose   UP \t", "-- \t+goose\t dOwN   ", "\n"},
		{"no spaces", "--+gooseUp", "--+gooseDown", "\n"},
		{"extra comment delimiters", "----+goose U--p", "-- -- +goose -- Do--wn --", "\n"},
		{"unicode whitespace", "\u00a0-- +goose\u00a0up", "--+goose DOWN\u00a0", "\n"},
		{"windows line endings", "--+goose Up", "--+goose down", "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := "-- Purpose"
			up, down := "SELECT 1;", "SELECT 2;"
			forward := header + tc.newline + tc.up + tc.newline + up + tc.newline
			migration := forward + tc.down + tc.newline + down
			require.Equal(t, forward, MigrationUpText(migration))
			require.Equal(t, up+tc.newline, MigrationUpBody(migration))

			preamble, forwardBody, backwardBody, ok := migrationSectionBodies([]byte(migration))
			require.True(t, ok)
			require.Equal(t, header, string(preamble))
			require.Equal(t, up, string(forwardBody))
			require.Equal(t, down, string(backwardBody))
		})
	}
}

func TestMigrationSectionRejectsLookalikeDirectives(t *testing.T) {
	for _, invalid := range []string{
		" -- +goose Down",
		"\t-- +goose Down",
		"-- +Goose Down",
		"-- +goose +goose Down",
		"-- +goose Down later",
		"-- Note: -- +goose Down",
		"SELECT '-- +goose Down';",
		"/* -- +goose Down */",
		"-- +goose StatementEnd",
	} {
		t.Run(invalid, func(t *testing.T) {
			forward := SectionUpMarker + "\n" + invalid + "\nSELECT 1;\n"
			require.Equal(t, forward, MigrationUpText(forward))
			_, ok := LocateMigrationSections([]byte(forward))
			require.False(t, ok)
			require.Equal(t, forward, MigrationUpText(forward+SectionDownMarker))
		})
	}
}

func TestLocateMigrationSectionsRequiresOneOfEachInOrder(t *testing.T) {
	up := SectionUpMarker + "\n"
	down := SectionDownMarker + "\n"
	for _, src := range []string{up, down, down + up, up + up + down, up + down + down} {
		_, ok := LocateMigrationSections([]byte(src))
		require.False(t, ok, "%q", src)
	}
	offsets, ok := LocateMigrationSections([]byte(up + SectionDownMarker))
	require.True(t, ok)
	require.Zero(t, offsets.UpDirective)
	require.Equal(t, len(up), offsets.UpBody)
	require.Equal(t, len(up), offsets.DownDirective)
	require.Equal(t, len(up)+len(SectionDownMarker), offsets.DownBody)
}
