// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	operationManifestName           = "operation-execution-v1"
	operationMigrationVersion int64 = 20261227070000
)

// readOperationManifest reads the release's ordered Goose versions from the
// product image. Older images omit the file.
func readOperationManifest() ([]int64, error) {
	return readOperationManifestFile(filepath.Join(filepath.Dir(deliveryProtocolMarker), operationManifestName))
}

func readOperationManifestFile(path string) ([]int64, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the Kaname image operation manifest: %w", err)
	}
	lines, terminated := strings.CutSuffix(string(data), "\n")
	if !terminated {
		return nil, errors.New("the Kaname image operation manifest has no final newline")
	}

	var versions []int64
	var previous int64
	for line := range strings.SplitSeq(lines, "\n") {
		version, err := strconv.ParseInt(line, 10, 64)
		if err != nil || version <= previous || strconv.FormatInt(version, 10) != line {
			return nil, fmt.Errorf("invalid migration version on line %d of the Kaname image operation manifest", len(versions)+1)
		}
		versions = append(versions, version)
		previous = version
	}
	if !slices.Contains(versions, operationMigrationVersion) {
		return nil, errors.New("the Kaname image operation manifest omits the operation execution migration")
	}
	return versions, nil
}

// matchingOperationHistory recognizes a prefix of the release's migration
// order, including the empty history before the baseline applies.
func matchingOperationHistory(history, versions []int64) bool {
	return len(history) <= len(versions) && slices.Equal(history, versions[:len(history)])
}
