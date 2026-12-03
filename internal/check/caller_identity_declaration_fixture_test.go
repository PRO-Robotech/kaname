// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"slices"
	"testing"
)

// CallerIdentityDeclarationFixtureForTest keeps the typed input fixed while
// each invocation of the judge performs a fresh registered RPC traversal.
func CallerIdentityDeclarationFixtureForTest(t *testing.T) (func() CallerIdentityReport, []CallerReadDeclaration) {
	t.Helper()
	const rpc = "fixture/service/FixtureService/RPC"
	const producer = "github.com/PRO-Robotech/corelib/operations.PrincipalFromContext"
	const leaf = "fixture/source"
	program := callerSoundnessProgram(t, "", `h.reader.read(); source.Value()`, `&Handler{reader:Concrete{}}`)
	t.Cleanup(func() { callerGraphs.Delete(program) })
	declarations := []CallerReadDeclaration{
		{RPC: rpc, Producer: producer, Site: "fixture/app.anchor", Kind: CallerObservation, Reason: "Direct fixture read."},
		{RPC: rpc, Producer: producer, Site: "(fixture/app.Concrete).read", Kind: CallerObservation, Reason: "Fixture read through the registered receiver."},
	}
	// This fixture package has no imports or access to a caller identity API.
	external := map[string]bool{leaf: true}
	return func() CallerIdentityReport {
		t.Helper()
		r := judgeCallerIdentity(program, declarations, external)
		if r.Invalid != "" || len(r.Findings) != 0 {
			t.Fatalf("lawful fixture did not complete: invalid=%q findings=%v", r.Invalid, r.Findings)
		}
		if !slices.Equal(r.Roots, []string{rpc}) || r.RPCs != 1 || r.Files != len(program.pkgs) || len(r.Reads) != len(declarations) {
			t.Fatalf("fixture roster or read inventory changed: roots=%v files=%d reads=%v", r.Roots, r.Files, r.Reads)
		}
		if !slices.Equal(r.ExternalLeaves, []string{leaf}) || r.ExcludedExternalCalls != 1 || len(r.IdentityFreeBindings) == 0 {
			t.Fatalf("fixture did not observe its external leaf: leaves=%v excluded=%d source positions=%v", r.ExternalLeaves, r.ExcludedExternalCalls, r.IdentityFreeBindings)
		}
		return r
	}, declarations
}
