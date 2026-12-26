// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// This checks the correspondence between composition roots and the architecture
// inventory. The listener and database tests check what those paths actually do.
func TestActiveActiveInventoryCoversRuntimeWiring(t *testing.T) {
	root := filepath.Join("..", "..")
	inventoryPath := filepath.Join(root, "docs", "engineering", "architecture", "active-active-inventory.md")
	raw, err := os.ReadFile(inventoryPath)
	if err != nil {
		t.Fatal(err)
	}
	inventory := string(raw)

	requireSymbol := func(fileSet *token.FileSet, node ast.Node, symbol string) {
		t.Helper()
		if !inventoryMentionsSymbol(inventory, symbol) {
			t.Errorf("%s: %s is missing from the active-active inventory", fileSet.Position(node.Pos()), symbol)
		}
	}

	for _, pattern := range []string{"cmd/*/main.go", "operator/cmd/*/main.go"} {
		entries, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil || len(entries) == 0 {
			t.Fatalf("locate runtime entry points for %s: %v", pattern, err)
		}
		for _, entry := range entries {
			path, err := filepath.Rel(root, entry)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(inventory, "](../../../"+filepath.ToSlash(path)+")") {
				t.Errorf("%s is missing from the active-active inventory", path)
			}
		}
	}

	for _, path := range []string{
		"cmd/kaname/serve.go",
		"cmd/kaname/grpc_register.go",
		"internal/handler/loginlanehttp/handler.go",
	} {
		fileSet := token.NewFileSet()
		source, err := parser.ParseFile(fileSet, filepath.Join(root, path), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(source, func(node ast.Node) bool {
			switch item := node.(type) {
			case *ast.AssignStmt:
				if len(item.Lhs) != 1 || len(item.Rhs) != 1 {
					break
				}
				switch inventorySymbol(item.Lhs[0]) {
				case "httpSurfaces":
					surfaces, ok := item.Rhs[0].(*ast.CompositeLit)
					if !ok || len(surfaces.Elts) == 0 {
						t.Errorf("%s: HTTP surface inventory has no literal entries", fileSet.Position(item.Pos()))
						break
					}
					for _, expr := range surfaces.Elts {
						surface, ok := expr.(*ast.CompositeLit)
						if !ok || len(surface.Elts) == 0 {
							t.Errorf("%s: HTTP surface has no inventory key", fileSet.Position(expr.Pos()))
							continue
						}
						requireSymbol(fileSet, surface, inventorySymbol(surface.Elts[0]))
					}
				case "tasks":
					for _, task := range inventoryTasks(item.Rhs[0]) {
						if !inventoryMentionsTask(inventory, task) {
							t.Errorf("%s: serve task has no corresponding inventory entry", fileSet.Position(task.Pos()))
						}
					}
				}
			case *ast.CallExpr:
				name := inventorySymbol(item.Fun)
				selector, _ := item.Fun.(*ast.SelectorExpr)
				switch {
				case selector != nil && strings.HasPrefix(selector.Sel.Name, "Register") &&
					strings.HasSuffix(selector.Sel.Name, "ServiceServer"):
					requireSymbol(fileSet, item, selector.Sel.Name)
				case selector != nil && (selector.Sel.Name == "Handle" || selector.Sel.Name == "HandleFunc"):
					requireSymbol(fileSet, item, inventorySymbol(item.Args[0]))
				case path == "cmd/kaname/serve.go" && inventoryRuntimeStart(name, selector):
					requireSymbol(fileSet, item, name)
				}
			}
			return true
		})
	}
}

func inventoryTasks(assignment ast.Expr) []ast.Expr {
	switch value := assignment.(type) {
	case *ast.CompositeLit:
		return value.Elts
	case *ast.CallExpr:
		if inventorySymbol(value.Fun) == "append" && len(value.Args) > 1 {
			return value.Args[1:]
		}
	}
	return []ast.Expr{assignment}
}

func inventoryMentionsTask(inventory string, task ast.Expr) bool {
	if call, ok := task.(*ast.CallExpr); ok {
		return inventoryMentionsSymbol(inventory, inventorySymbol(call.Fun))
	}
	if _, ok := task.(*ast.FuncLit); !ok {
		return inventoryMentionsSymbol(inventory, inventorySymbol(task))
	}
	mentioned := false
	ast.Inspect(task, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			name := inventorySymbol(call.Fun)
			_, shortName, _ := strings.Cut(name, ".")
			mentioned = mentioned || inventoryMentionsSymbol(inventory, name) || inventoryMentionsSymbol(inventory, shortName)
		}
		return !mentioned
	})
	return mentioned
}

func inventoryMentionsSymbol(inventory, symbol string) bool {
	return symbol != "" && strings.Contains(inventory, "\x60"+symbol+"\x60")
}

func inventoryRuntimeStart(name string, selector *ast.SelectorExpr) bool {
	if selector != nil {
		switch selector.Sel.Name {
		case "Run", "RunOnce", "RunEvery", "Serve", "ServeSurface", "Start", "StartRetentionSweep":
			return true
		}
	}
	for _, prefix := range []string{"start", "run"} {
		suffix, ok := strings.CutPrefix(name, prefix)
		if ok && suffix != "" && unicode.IsUpper(rune(suffix[0])) {
			return true
		}
	}
	switch name {
	case "bootstrapAdminTask", "inviteMailDrainerTask", "superviseStartupTask":
		return true
	}
	return false
}

func inventorySymbol(expr ast.Expr) string {
	switch value := expr.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return inventorySymbol(value.X) + "." + value.Sel.Name
	case *ast.BasicLit:
		route, _ := strconv.Unquote(value.Value)
		return route
	}
	return ""
}
