// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"context"
	"fmt"
	"slices"
)

// CallerIdentityRegisteredInventoryForTest checks registration and declaration
// keys without traversing handler bodies.
func CallerIdentityRegisteredInventoryForTest(ctx context.Context, root string, declared []CallerReadDeclaration) ([]string, error) {
	listing, err := bindingPairListingFor(ctx, root, []string{"cmd/kaname"})
	if err != nil {
		return nil, err
	}
	listing.mu.Lock()
	defer listing.mu.Unlock()
	program, err := listing.program(nil)
	if err != nil {
		return nil, err
	}
	graph := callerGraphFor(program, nil)
	graph.ctx = ctx
	graph.safeExternal = callerExternalLeafProof(listing)
	registration := graph.registeredCallerRoots()
	report := registration.report
	graph.refuseCallerSemanticOverflow(&report)
	if err := callerPartitionReportOK(ctx, report); err != nil {
		return nil, err
	}
	for _, rpc := range report.Roots {
		if len(registration.nodes[rpc]) == 0 {
			return nil, fmt.Errorf("у зарегистрированного RPC нет реализации: %s", rpc)
		}
	}
	narrow, err := callerRuntimeNarrowing(program)
	if err != nil {
		return nil, err
	}
	if err := callerPartitionDeclarationRoots(report.Roots, declared, narrow); err != nil {
		return nil, err
	}
	return report.Roots, nil
}

type CallerIdentityPartitionFactsForTest struct {
	Reads      []CallerIdentityRead
	ReadCounts map[string]int
	Semantic   [4]uint64
}

// CallerIdentityPartitionForTest uses the ordinary solver on the selected
// methods and checks their declarations against the observations it completed.
func CallerIdentityPartitionForTest(ctx context.Context, root string, registry, selected []string, declared []CallerReadDeclaration) (CallerIdentityPartitionFactsForTest, error) {
	var empty CallerIdentityPartitionFactsForTest
	if len(registry) == 0 || len(selected) == 0 {
		return empty, fmt.Errorf("пустой перечень зарегистрированных или выбранных RPC")
	}
	listing, err := bindingPairListingFor(ctx, root, []string{"cmd/kaname"})
	if err != nil {
		return empty, err
	}
	listing.mu.Lock()
	defer listing.mu.Unlock()
	program, err := listing.program(nil)
	if err != nil {
		return empty, err
	}
	scope := callerRegisteredWalk{rpcs: selected}
	report := scope.collect(ctx, program, callerExternalLeafProof(listing), nil)
	if err := callerPartitionReportOK(ctx, report); err != nil {
		return empty, err
	}
	if scope.readSet == nil || !slices.Equal(report.Roots, registry) {
		return empty, fmt.Errorf("обход не завершён или изменился перечень зарегистрированных RPC")
	}
	narrow, err := callerRuntimeNarrowing(program)
	if err != nil {
		return empty, err
	}
	if err := callerPartitionDeclarationRoots(report.Roots, declared, narrow); err != nil {
		return empty, err
	}
	evidence := callerDeclarationEvidence{readSet: scope.readSet, narrow: make(map[string]bool), appliedNarrow: scope.appliedNarrow}
	readCounts := make(map[string]int, len(selected))
	for _, rpc := range selected {
		readCounts[rpc] = 0
		if narrow[rpc] {
			evidence.narrow[rpc] = true
		}
	}
	var selectedDeclarations []CallerReadDeclaration
	for _, declaration := range declared {
		if _, present := readCounts[declaration.RPC]; present {
			selectedDeclarations = append(selectedDeclarations, declaration)
		}
	}
	for _, read := range report.Reads {
		if _, present := readCounts[read.RPC]; !present {
			return empty, fmt.Errorf("обход вернул чтение вне выбранных RPC: %s", read.RPC)
		}
		readCounts[read.RPC]++
	}
	if findings := evidence.findings(report.Reads, selectedDeclarations); len(findings) != 0 {
		slices.Sort(findings)
		return empty, fmt.Errorf("находки по выбранным RPC: %v", findings)
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return CallerIdentityPartitionFactsForTest{Reads: report.Reads, ReadCounts: readCounts, Semantic: scope.semantic}, nil
}

func callerPartitionDeclarationRoots(registry []string, declared []CallerReadDeclaration, narrow map[string]bool) error {
	var findings []string
	for _, row := range declared {
		if _, present := slices.BinarySearch(registry, row.RPC); !present {
			findings = append(findings, fmt.Sprintf("объявление чтения для незарегистрированного RPC %s -> %s @ %s", row.RPC, row.Producer, row.Site))
		}
	}
	for rpc := range narrow {
		if _, present := slices.BinarySearch(registry, rpc); !present {
			findings = append(findings, "объявление runtime-сужения для незарегистрированного RPC "+rpc)
		}
	}
	if len(findings) != 0 {
		slices.Sort(findings)
		return fmt.Errorf("%v", findings)
	}
	return nil
}

func callerPartitionReportOK(ctx context.Context, report CallerIdentityReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if report.Invalid != "" || len(report.Findings) != 0 || report.Files == 0 || len(report.Roots) == 0 || report.RPCs != len(report.Roots) || !slices.IsSorted(report.Roots) {
		return fmt.Errorf("перепись RPC недействительна: файлы %d, RPC %d, причина %q, находки %v", report.Files, report.RPCs, report.Invalid, report.Findings)
	}
	return nil
}
