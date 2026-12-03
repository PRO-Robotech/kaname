// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package testtree locates the Go module that checker tests inspect.
package testtree

import (
	"os"
	"testing"

	"golang.org/x/mod/modfile"

	"github.com/PRO-Robotech/kaname/internal/treeroot"
)

// ModuleRoot finds the nearest go.mod from the test package directory.
func ModuleRoot(t *testing.T) string {
	t.Helper()
	root, err := treeroot.ModuleRootFrom(".")
	if err != nil {
		t.Fatalf("корень модуля: %v", err)
	}
	return root
}

// ModulePath reads the module path from the given module's go.mod.
func ModulePath(t *testing.T, root string) string {
	t.Helper()
	module, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("корень модуля: %v", err)
	}
	data, err := module.ReadFile("go.mod")
	closeErr := module.Close()
	if err != nil {
		t.Fatalf("go.mod: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("закрытие корня модуля: %v", closeErr)
	}
	path := modfile.ModulePath(data)
	if path == "" {
		t.Fatalf("go.mod %s не называет модуль", root)
	}
	return path
}
