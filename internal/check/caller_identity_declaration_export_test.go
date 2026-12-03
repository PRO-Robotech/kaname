// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// DeclarationFindingsForTest меняет только список описаний законного дерева.
func (r CallerIdentityReport) DeclarationFindingsForTest(declared []CallerReadDeclaration) ([]string, error) {
	if r.Invalid != "" || r.declarationEvidence == nil || len(r.Findings) != 0 {
		return nil, fmt.Errorf("нет завершённого законного обхода: invalid=%q findings=%v", r.Invalid, r.Findings)
	}
	return r.declarationEvidence.findings(r.Reads, declared), nil
}

// CallerIdentityOverlayReportForTest holds declaration evidence for the selected
// registered methods in one source overlay.
type CallerIdentityOverlayReportForTest struct {
	Findings        []string
	registeredRoots []string
	rpcs            []string
	reads           []CallerIdentityRead
	evidence        callerDeclarationEvidence
}

// CallerIdentityOverlayBaselineForTest obtains the real registration inventory
// and verifies the baseline for the one RPC exercised by every overlay form.
func CallerIdentityOverlayBaselineForTest(ctx context.Context, root string, declared []CallerReadDeclaration, rpc string) ([]string, error) {
	report, err := callerIdentityScopedFindingsForTest(ctx, root, declared, nil, nil, []string{rpc})
	if err != nil {
		return nil, err
	}
	if len(report.Findings) != 0 {
		return nil, fmt.Errorf("исходный RPC %s не прошёл проверку: %v", rpc, report.Findings)
	}
	return report.registeredRoots, nil
}

func CallerIdentityOverlayFindingsForTest(ctx context.Context, root string, declared []CallerReadDeclaration, overlay map[string]string, baselineRoots, selectedRPCs []string) (CallerIdentityOverlayReportForTest, error) {
	if len(overlay) == 0 || len(baselineRoots) == 0 || len(selectedRPCs) == 0 {
		return CallerIdentityOverlayReportForTest{}, fmt.Errorf("нужны наложение, исходная регистрация и перечень выбранных RPC")
	}
	return callerIdentityScopedFindingsForTest(ctx, root, declared, overlay, baselineRoots, selectedRPCs)
}

func callerIdentityScopedFindingsForTest(ctx context.Context, root string, declared []CallerReadDeclaration, overlay map[string]string, baselineRoots, selectedRPCs []string) (CallerIdentityOverlayReportForTest, error) {
	var empty CallerIdentityOverlayReportForTest
	listing, err := bindingPairListingFor(ctx, root, []string{"cmd/kaname"})
	if err != nil {
		return empty, err
	}
	listing.mu.Lock()
	defer listing.mu.Unlock()
	program, err := listing.program(overlay)
	if err != nil {
		return empty, err
	}
	if len(overlay) != 0 {
		// Each load reads the overlay anew, including repeated calls with the same paths.
		defer callerGraphs.Delete(program)
	}
	proof := callerExternalLeafProof(listing)
	narrow, err := callerRuntimeNarrowing(program)
	if err != nil {
		return empty, err
	}
	result := CallerIdentityOverlayReportForTest{
		evidence: callerDeclarationEvidence{
			readSet:       make(map[string]bool),
			narrow:        make(map[string]bool),
			appliedNarrow: make(map[CallerIdentityRead]bool),
		},
	}
	for _, rpc := range selectedRPCs {
		if rpc == "" || slices.Contains(result.rpcs, rpc) {
			return empty, fmt.Errorf("пустой или повторный выбранный RPC: %q", rpc)
		}
		scope := callerRegisteredWalk{rpcs: []string{rpc}}
		report := scope.collect(ctx, program, proof, nil)
		if report.Invalid != "" || scope.readSet == nil {
			return empty, fmt.Errorf("обход %s не завершён: %s %v", rpc, report.Invalid, report.Findings)
		}
		if len(baselineRoots) != 0 && !slices.Equal(report.Roots, baselineRoots) {
			return empty, fmt.Errorf("наложение изменило перечень зарегистрированных RPC: базовый %v, полученный %v", baselineRoots, report.Roots)
		}
		result.registeredRoots = report.Roots
		result.rpcs = append(result.rpcs, rpc)
		result.reads = append(result.reads, report.Reads...)
		result.Findings = append(result.Findings, report.Findings...)
		maps.Copy(result.evidence.readSet, scope.readSet)
		maps.Copy(result.evidence.appliedNarrow, scope.appliedNarrow)
		if narrow[rpc] {
			result.evidence.narrow[rpc] = true
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	result.Findings = append(result.Findings, result.declarationFindings(declared)...)
	slices.Sort(result.Findings)
	return result, nil
}

func (r CallerIdentityOverlayReportForTest) declarationFindings(declared []CallerReadDeclaration) []string {
	var selected []CallerReadDeclaration
	for _, row := range declared {
		if slices.Contains(r.rpcs, row.RPC) {
			selected = append(selected, row)
		}
	}
	return r.evidence.findings(r.reads, selected)
}

func (r CallerIdentityOverlayReportForTest) DeclarationFindingsForTest(declared []CallerReadDeclaration) ([]string, error) {
	if len(r.rpcs) == 0 || len(r.Findings) != 0 {
		return nil, fmt.Errorf("нет завершённого законного обхода выбранных RPC: %v", r.Findings)
	}
	return r.declarationFindings(declared), nil
}
