// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"context"
	"maps"
	"slices"
	"testing"
)

func callerTerminalEffectTestGraphs(t *testing.T, setup, body string) (callSrc, *callerGraph, *callerGraph) {
	t.Helper()
	p := callerSoundnessProgram(t, setup, body, "&Handler{}")
	t.Cleanup(func() { callerGraphs.Delete(p) })
	fast, ordinary := callerGraphFor(p, nil), callerGraphFor(p, nil)
	for _, g := range []*callerGraph{fast, ordinary} {
		g.ctx = context.Background()
		g.lifetimeScanning, g.effectScanning = true, true
		g.safeExternal = map[string]bool{"fixture/source": true}
	}
	for _, site := range fast.lifetimeCalls {
		if site.pkg == p.root && site.fk.fn != nil && site.fk.fn.Name() == "RPC" {
			if fn := callerFunction(site.pkg, site.call.Fun); fn == nil || fn.Name() != "anchor" {
				return site, fast, ordinary
			}
		}
	}
	t.Fatal("missing typed callee")
	return callSrc{}, nil, nil
}

func callerTerminalEffectTestEqual(t *testing.T, site callSrc, fast, ordinary *callerGraph) {
	t.Helper()
	src := valueSrc{pkg: site.pkg, fk: site.fk, expr: site.call.Fun, tuple: -1}
	want, wantUnknown := ordinary.resolve(src, false, map[callerResolveKey]bool{})
	got, unknown := fast.resolveCallerEffectCallee(site)
	if unknown != wantUnknown || !slices.Equal(got, want) || !maps.Equal(fast.identityFree, ordinary.identityFree) ||
		callerReuseMarks(fast) != callerReuseMarks(ordinary) || fast.bindingEpoch != ordinary.bindingEpoch ||
		fast.work.ResolveQueries != ordinary.work.ResolveQueries || fast.work.ResolveEvaluations != ordinary.work.ResolveEvaluations ||
		fast.work.ResolveInitialHits != ordinary.work.ResolveInitialHits || fast.objectExecutions.version != ordinary.objectExecutions.version {
		t.Fatal("effect callee changed the answer, marks, bindings, memo work or retirement version")
	}
}

func TestCallerIdentityTerminalEffectCallee(t *testing.T) {
	for _, tc := range []struct {
		name, setup, body string
		terminal          bool
	}{
		{"named", "func plain() {}", "plain()", true},
		{"package-selector", "", "source.Value()", true},
		{"direct-method", "", "Benign{}.read()", true},
		{"method-expression", "", "Benign.read(Benign{})", true},
		{"promoted", "type Embedded struct{ Benign }", "Embedded{}.read()", false},
		{"interface", "", "var subject Reader = Benign{}; subject.read()", false},
		{"function-value", "func plain() {}", "callback := plain; callback()", false},
		{"explicit-instantiation", "func generic[T any]() {}", "generic[int]()", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site, fast, ordinary := callerTerminalEffectTestGraphs(t, tc.setup, tc.body)
			if callerTerminalEffectCallee(site.pkg, site.call.Fun) != tc.terminal {
				t.Fatal("unexpected terminal callee classification")
			}
			callerTerminalEffectTestEqual(t, site, fast, ordinary)
			if (tc.terminal && (fast.work.OriginTransferOwners != 0 || ordinary.work.OriginTransferOwners != 1)) ||
				(!tc.terminal && fast.work.OriginTransferOwners != ordinary.work.OriginTransferOwners) {
				t.Fatal("unexpected origin owner use on the cold path")
			}
			version := fast.objectExecutions.version
			callerTerminalEffectTestEqual(t, site, fast, ordinary)
			if tc.terminal && (fast.work.ResolveInitialHits != 1 || fast.objectExecutions.version != version) {
				t.Fatal("an ordinary warm memo hit must precede retirement")
			}
		})
	}
}

func TestCallerIdentityTerminalEffectCalleeKeepsRetirement(t *testing.T) {
	for _, stale := range []bool{false, true} {
		site, fast, ordinary := callerTerminalEffectTestGraphs(t, "func plain() {}", "plain()")
		for _, g := range []*callerGraph{fast, ordinary} {
			owner := g.beginCallerOrigin(map[callerResolveKey]bool{})
			key := callerResolveKeyFor(valueSrc{pkg: site.pkg, expr: site.call.Fun, tuple: -1}, true)
			frame := g.beginCallerOriginFrame(owner, key)
			g.addCallerSemantic(1, 0, 0, 0)
			g.endCallerOriginFrame(owner, frame, nil, true)
			g.endCallerOrigin(owner)
			if g.objectExecutions.originRecords != frame || !frame.retained {
				t.Fatal("fixture did not retain an unrelated partial record")
			}
			if stale {
				g.bindingEpoch++
			}
		}
		callerTerminalEffectTestEqual(t, site, fast, ordinary)
		if (fast.objectExecutions.originRecords == nil) != stale || (ordinary.objectExecutions.originRecords == nil) != stale ||
			(fast.work.OriginTransferOwners == ordinary.work.OriginTransferOwners) == stale {
			t.Fatal("live origin retention or normal stale retirement changed")
		}
	}
}

type callerTerminalEffectTestContext struct{ context.Context }

func TestCallerIdentityTerminalEffectCalleeFallbacks(t *testing.T) {
	site, fast, ordinary := callerTerminalEffectTestGraphs(t, "func plain() {}", "plain()")
	for _, g := range []*callerGraph{fast, ordinary} {
		g.ctx = callerTerminalEffectTestContext{context.Background()}
	}
	callerTerminalEffectTestEqual(t, site, fast, ordinary)
	if fast.work.OriginTransferOwners != 0 || ordinary.work.OriginTransferOwners != 0 {
		t.Fatal("an unsupported context acquired an origin ticket")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, g := range []*callerGraph{fast, ordinary} {
		g.ctx = ctx
	}
	callerTerminalEffectTestEqual(t, site, fast, ordinary)
}
