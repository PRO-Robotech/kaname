// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const (
	historicalOperationPredecessor = "20261227065930"
	historicalOperationVersion     = "20261227070000"
	historicalOperationFile        = historicalOperationVersion + "_operation_execution.sql"
)

// This manifest pins original bytes as well as original Goose identifiers.
// A shallow checkout needs only the current embedded SQL to rebuild the FS.
//
//go:embed testdata/historical-operation-execution.sha256
var historicalOperationManifest string

func historicalOperationMigrations(t *testing.T) (fstest.MapFS, []int64) {
	t.Helper()
	source := make(fstest.MapFS, 200)
	versions := []int64{0}
	var archiveVerified bool
	for line := range strings.SplitSeq(historicalOperationManifest, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		require.GreaterOrEqual(t, len(fields), 2)
		require.LessOrEqual(t, len(fields), 3)
		checksum, name := fields[0], fields[1]
		path := name
		if len(fields) == 3 {
			path = fields[2]
		}
		embedded := migrations.FS
		if name == writerMigration {
			embedded = migrations.Historical
		}
		data, err := fs.ReadFile(embedded, path)
		require.NoError(t, err)
		data = historicalOperationSQL(t, name, data)
		require.Equal(t, checksum, fmt.Sprintf("%x", sha256.Sum256(data)), "historical SQL %s", name)
		if name == writerMigration {
			require.False(t, archiveVerified, "duplicate archived migration")
			archiveVerified = true
			continue
		}
		prefix, _, ok := strings.Cut(name, "_")
		require.True(t, ok, "migration %s has no version", name)
		version, err := strconv.ParseInt(prefix, 10, 64)
		require.NoError(t, err)
		require.Greater(t, version, versions[len(versions)-1], "manifest must list unique ascending versions")
		require.NotContains(t, source, name)
		source[name] = &fstest.MapFile{Data: data}
		versions = append(versions, version)
	}

	require.True(t, archiveVerified, "missing historical registration archive")
	require.Len(t, source, 200)
	require.Equal(t, historicalOperationPredecessor, strconv.FormatInt(versions[199], 10))
	require.Equal(t, historicalOperationVersion, strconv.FormatInt(versions[200], 10))
	return source, versions
}

// Undo the only body changes in the current copies. Each reconstructed file
// is checked against the digest of its original Git blob before it can run.
func historicalOperationSQL(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	replace := func(from, to string, count int) {
		t.Helper()
		require.Equal(t, count, bytes.Count(data, []byte(from)), "historical SQL delta for %s", name)
		data = bytes.ReplaceAll(data, []byte(from), []byte(to))
	}
	switch name {
	case "20261227065600_role_output_reservation.sql":
		replace("                (audit, 'workload_siem_account_event', 'workload_siem_account_event', 5, '',\n"+
			"                    '78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a'),\n", "", 1)
		replace("3ef69533eb05d64b2b0b0d2ecdadda77c10ae04fba2575a25fedfbc727db7d7c",
			"667f7e7ca687b9f8300b969777492dace5d9b6edd56c3d08322e001f7298a001", 2)
	case historicalOperationFile:
		replace("c.target_version=20261228044326", "c.target_version="+historicalOperationVersion, 1)
	}
	return data
}
