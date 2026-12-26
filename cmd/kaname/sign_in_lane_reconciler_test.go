// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// kaname#116: отдельный реконсайлер без общего наблюдателя оставлял первый
// вход вне гистограмм. В kaname#1282 глаголы первого входа передают работу общей
// очереди в транзакции активации; размер измеряет фоновый исполнитель.
// Исторические инъекции сохраняют проверку обнаружения собственного экземпляра
// и параметра реконсайлера даже при смене псевдонима импорта.
package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"testing"
)

const (
	// hookLaneFile — файл сборщика полосы своего входа.
	hookLaneFile = "loginlane.go"
	// hookLaneBuilder — сам сборщик.
	hookLaneBuilder = "buildLoginLane"
	// reconcilePkgPath — путь импорта реконсайлера привязки.
	reconcilePkgPath = "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	// reconcileTypeName — тип исторического параметра сборщика.
	reconcileTypeName = "Reconciler"
)

// hookLaneReading — что разбор увидел в одном файле.
type hookLaneReading struct {
	// Alias — псевдоним импорта реконсайлера; пусто, если он не импортирован.
	Alias string
	// Builds — координаты построений `<псевдоним>.New(...)`.
	Builds []int
	// AcceptsReconciler — принимает ли сборщик параметр типа `*<псевдоним>.Reconciler`.
	AcceptsReconciler bool
	// Calls — вызовов прочитано, перепись.
	Calls int
	// Params — параметров сборщика прочитано, перепись.
	Params int
}

// readHookLane — предикат. Вынесен функцией: инъекция зовёт ТОТ ЖЕ разбор,
// иначе она доказывает способность упасть у своей копии.
func readHookLane(path string, src []byte, builderName string) (hookLaneReading, error) {
	var out hookLaneReading
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return out, err
	}
	for _, spec := range f.Imports {
		p, uerr := strconv.Unquote(spec.Path.Value)
		if uerr != nil || p != reconcilePkgPath {
			continue
		}
		if spec.Name != nil {
			out.Alias = spec.Name.Name
		} else {
			out.Alias = "reconcile"
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			out.Calls++
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "New" {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == out.Alias {
					out.Builds = append(out.Builds, fset.Position(call.Pos()).Line)
				}
			}
		}
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Name.Name != builderName || fd.Type.Params == nil {
			return true
		}
		for _, p := range fd.Type.Params.List {
			out.Params++
			star, ok := p.Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			sel, ok := star.X.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != reconcileTypeName {
				continue
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == out.Alias {
				out.AcceptsReconciler = true
			}
		}
		return true
	})
	return out, nil
}

// asyncHookLaneViolation judges the current contract. The same reading also
// recognizes the earlier legal and defective forms exercised by the #116 tests.
func asyncHookLaneViolation(r hookLaneReading) string {
	switch {
	case r.Params == 0 || r.Calls == 0:
		return "сборщик полосы первого входа не прочитан"
	case len(r.Builds) > 0:
		return "сборщик полосы первого входа строит реконсайлер"
	case r.AcceptsReconciler:
		return "сборщик полосы первого входа принимает реконсайлер"
	case r.Alias != "":
		return "полоса первого входа импортирует пакет реконсайлера"
	default:
		return ""
	}
}

func TestHookLaneLeavesReconciliationToTheQueue(t *testing.T) {
	src, err := os.ReadFile(hookLaneFile)
	if err != nil {
		t.Fatal(err)
	}
	r, err := readHookLane(hookLaneFile, src, hookLaneBuilder)
	if err != nil {
		t.Fatal(err)
	}
	if problem := asyncHookLaneViolation(r); problem != "" {
		t.Fatalf("%s: %s (%+v)", hookLaneFile, problem, r)
	}
}

// queuedBindingSizeWiring verifies the recorder on the engine actually handed
// to the worker with a work queue. A recorder on another engine or an unused
// local variable cannot provide observations from these passes.
func queuedBindingSizeWiring(path string, src []byte) (workers, observed int, err error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		return 0, 0, err
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isLaneSelector(call.Fun, "seed", "NewReconcileWorker") || len(call.Args) != 3 {
			return true
		}
		cfg, ok := call.Args[2].(*ast.CompositeLit)
		if !ok || !isLaneSelector(cfg.Type, "seed", "ReconcileWorkerConfig") {
			return true
		}
		for _, e := range cfg.Elts {
			field, ok := e.(*ast.KeyValueExpr)
			if ok && laneIdentifier(field.Key) == "Work" && laneIdentifier(field.Value) != "nil" {
				workers++
				if usesSharedBindingSizeRecorder(call.Args[0]) {
					observed++
				}
			}
		}
		return true
	})
	return workers, observed, nil
}

func usesSharedBindingSizeRecorder(engine ast.Expr) bool {
	name, ok := engine.(*ast.Ident)
	if !ok || name.Obj == nil || name.Obj.Kind != ast.Var {
		return false
	}
	def, ok := name.Obj.Decl.(*ast.AssignStmt)
	if !ok || len(def.Lhs) != 1 || len(def.Rhs) != 1 {
		return false
	}
	wiring, ok := def.Rhs[0].(*ast.CallExpr)
	if !ok || len(wiring.Args) != 1 || !isLaneSelector(wiring.Args[0], "svcs", "bindingSizeRecorder") {
		return false
	}
	withRecorder, ok := wiring.Fun.(*ast.SelectorExpr)
	if !ok || withRecorder.Sel.Name != "WithSizeRecorder" {
		return false
	}
	ctor, ok := withRecorder.X.(*ast.CallExpr)
	return ok && isLaneSelector(ctor.Fun, "reconcile", "New")
}

func isLaneSelector(x ast.Expr, receiver, member string) bool {
	sel, ok := x.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == member && laneIdentifier(sel.X) == receiver
}

func laneIdentifier(x ast.Expr) string {
	if id, ok := x.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func TestQueuedBindingReconciliationMeasuresMaterialization(t *testing.T) {
	const path = "serve.go"
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	workers, observed, err := queuedBindingSizeWiring(path, src)
	if err != nil {
		t.Fatal(err)
	}
	if workers != 1 || observed != workers {
		t.Fatalf("%s: рабочих очередей пересчёта %d, из них с общим наблюдателем %d; нужна одна очередь с services.bindingSizeRecorder",
			path, workers, observed)
	}
}
