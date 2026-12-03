// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"context"
	"go/ast"
	"testing"
)

func TestCallerIdentityDeferredCaptureIsReadSpecific(t *testing.T) {
	for _, tc := range []struct {
		name, factory, errorCheck, deferred, after string
		closed, unknown, nilValue                  bool
	}{
		{name: "owned", factory: "Owned{}", closed: true},
		{name: "late-rebind", factory: "Owned{}", after: "tx = a.transaction;"},
		{name: "address-exposed", factory: "Owned{}", after: "_ = &tx;"},
		{name: "second-capture", factory: "Owned{}", after: "_ = func() { observe(tx) };"},
		{name: "indirect-defer", factory: "Owned{}", deferred: "later := func() { _ = cleanup(tx) }; defer later()"},
		{name: "label", factory: "Owned{}", after: "done: return; goto done;"},
		{name: "no-error-exit", factory: "Owned{}", errorCheck: "_ = err"},
		{name: "opaque-result", factory: "source.Value().(Lease)", closed: true, unknown: true},
		{name: "nil-result", factory: "nil", closed: true, nilValue: true},
		{name: "typed-nil-result", factory: "(*Owned)(nil)", closed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errorCheck := tc.errorCheck
			if errorCheck == "" {
				errorCheck = "return"
			}
			deferStmt := tc.deferred
			if deferStmt == "" {
				deferStmt = "defer func() { _ = cleanup(tx) }()"
			}
			p := callerSoundnessProgram(t, `
type Lease interface{ Release() }
type Borrowed struct{}
func (Borrowed) Release() {}
type Owned struct{}
func (Owned) Release() {}
type State struct{ transaction Lease }
func open() (Lease,error) { return `+tc.factory+`,nil }
func cleanup(tx Lease) error { tx.Release(); return nil }
func observe(Lease) {}
func use(a *State) {
    tx := a.transaction
    if tx == nil {
        var err error
        tx,err = open()
        if err != nil { `+errorCheck+` }
        `+deferStmt+`
    }
    observe(tx)
    `+tc.after+`
}
`, `use(&State{transaction:Borrowed{}}); use(&State{})`, `&Handler{}`)
			g := newCallerGraph(p)
			g.ctx = context.Background()
			g.safeExternal = map[string]bool{"fixture/source": true}
			g.lifetimeScanning = true
			var deferred, ordinary valueSrc
			var cleanupNode callerNode
			var release ast.Expr
			for node, body := range g.bodies {
				if node.fn != nil && body.sp == p.root && node.fn.Name() == "cleanup" {
					cleanupNode = node
					release = body.node.(*ast.BlockStmt).List[0].(*ast.ExprStmt).X.(*ast.CallExpr).Fun
				}
				if body.sp != p.root || node.lit == nil && (node.fn == nil || node.fn.Name() != "use") {
					continue
				}
				ast.Inspect(body.node, func(n ast.Node) bool {
					if _, nested := n.(*ast.FuncLit); nested {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok || len(call.Args) != 1 {
						return true
					}
					fn := callerFunction(body.sp, call.Fun)
					if fn != nil && fn.Name() == "cleanup" && node.lit != nil {
						deferred = valueSrc{pkg: body.sp, fk: callerKey(node), expr: call.Args[0], tuple: -1}
						g.bindCaller(body.sp, node, call, callerNode{fn: fn})
					}
					if fn != nil && fn.Name() == "observe" && node.lit == nil {
						ordinary = valueSrc{pkg: body.sp, fk: callerKey(node), expr: call.Args[0], tuple: -1}
					}
					return true
				})
			}
			if deferred.expr == nil || ordinary.expr == nil || release == nil {
				t.Fatal("missing captured and ordinary reads")
			}
			stored, closed := g.deferredCaptureSources[deferred]
			if closed != tc.closed || closed && (stored.tuple != 0 || stored.fk != ordinary.fk) {
				t.Fatalf("capture source = %#v, admitted = %t, want admitted = %t", stored, closed, tc.closed)
			}
			v := callerVariable(p.root, deferred.expr)
			wantWrites := 2
			if tc.name == "late-rebind" {
				wantWrites++
			}
			if len(g.sources(v)) != wantWrites {
				t.Fatal("the capture proof changed the ordinary variable source inventory")
			}
			nameOf := func(origins []callerOrigin, name string) bool {
				for _, origin := range origins {
					if typ := namedOf(origin.typ); typ != nil && typ.Obj().Name() == name {
						return true
					}
				}
				return false
			}
			for range 2 { // The memo must keep these two reads separate.
				outer, _ := g.resolve(ordinary, true, map[callerResolveKey]bool{})
				if !nameOf(outer, "Borrowed") {
					t.Fatal("ordinary read lost the known borrowed value")
				}
				inside, unknown := g.resolve(deferred, true, map[callerResolveKey]bool{})
				if nameOf(inside, "Borrowed") == tc.closed {
					t.Fatalf("deferred read borrowed reachability disagrees with closed capture: %t", tc.closed)
				}
				if tc.closed {
					nilValue := false
					for _, origin := range inside {
						nilValue = nilValue || origin.nilValue
					}
					if unknown != tc.unknown || nilValue != tc.nilValue || nameOf(inside, "Owned") == (tc.unknown || tc.nilValue) {
						t.Fatalf("selected factory result changed: origins=%#v unknown=%t", inside, unknown)
					}
				}
			}
			targets, unknown := g.targets(p.root, cleanupNode, release)
			hasTarget := func(name string) bool {
				for _, node := range targets {
					if node.fn == nil || node.fn.Signature().Recv() == nil {
						continue
					}
					if typ := namedOf(node.fn.Signature().Recv().Type()); typ != nil && typ.Obj().Name() == name {
						return true
					}
				}
				return false
			}
			if hasTarget("Borrowed") == tc.closed || tc.closed && (unknown != tc.unknown || hasTarget("Owned") == (tc.unknown || tc.nilValue)) {
				t.Fatalf("cleanup targets=%v unknown=%t disagree with the captured source", targets, unknown)
			}
		})
	}
}
