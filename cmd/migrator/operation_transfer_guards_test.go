// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"strings"
	"testing"
)

func TestOperationTransferGuardsMatchLauncher(t *testing.T) {
	source, err := os.ReadFile("../../operator/cmd/kaname-launch/operation_enrollment.go")
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "const operationGuardsSQL = `"
	_, body, found := strings.Cut(string(source), prefix)
	guard, rest, closed := strings.Cut(body, "`")
	if !found || !closed || !strings.HasPrefix(rest, "\n") || strings.Count(string(source), prefix) != 1 || guard != operationTransferGuardsSQL {
		t.Fatal("operation transfer and launcher must verify the same guard declarations")
	}
}
