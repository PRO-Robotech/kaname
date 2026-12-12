// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func loadFullCallerBoundary(ctx context.Context, root string) (*surfaceProgram, []boundaryRPC, error) {
	listing, err := bindingPairListingFor(ctx, root, []string{"cmd/kaname"})
	if err != nil {
		return nil, nil, err
	}
	listing.mu.Lock()
	defer listing.mu.Unlock()
	p, err := listing.program(nil)
	if err != nil {
		return nil, nil, err
	}
	registered, err := callerBoundaryRPCs(p)
	if err != nil {
		return nil, nil, err
	}
	return p, registered, nil
}

func boundaryRuntimeNarrowing(registered []boundaryRPC) map[string]bool {
	narrowed := map[string]bool{}
	profiles := moduleidentity.Profiles()
	for _, rpc := range registered {
		if rpc.Listener != "internal" {
			continue
		}
		for _, profile := range profiles {
			if authzguard.NarrowsCallerArgument(rpc.Wire, profile) {
				narrowed[rpc.Wire] = true
			}
		}
	}
	return narrowed
}

func TestCallerBoundaryAllRPCs(t *testing.T) {
	started := time.Now()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	p, registered, err := loadFullCallerBoundary(t.Context(), root)
	require.NoError(t, err)
	loaded := time.Since(started)

	wires := make(map[string]bool)
	listeners := make(map[string]int)
	for _, rpc := range registered {
		wires[rpc.Wire] = true
		listeners[rpc.Listener]++
	}
	require.GreaterOrEqual(t, len(wires), 133)
	require.Contains(t, wires, iamv1.InternalIAMService_Check_FullMethodName)
	require.Contains(t, wires, "/corelib.operation.OperationService/Cancel")
	require.Contains(t, wires, "/corelib.subscription.InternalSubscriptionService/Subscribe")

	authorized, findings := checkCallerBoundaryDeclarations(p, registered, boundaryRuntimeNarrowing(registered))
	references, directFindings := checkCallerBoundaryDirectReads(p, registered)
	t.Logf("%d unique RPCs (%d public, %d internal registrations), %d module declarations, %d identity reader references in RPC bodies; load %s, checks %s",
		len(wires), listeners["public"], listeners["internal"], len(authorized), references,
		loaded.Round(time.Millisecond), (time.Since(started) - loaded).Round(time.Millisecond))
	for _, finding := range append(findings, directFindings...) {
		t.Error(finding)
	}
}

func TestCallerBoundaryAllRPCsDeclarationTwins(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	p, registered, err := loadFullCallerBoundary(ctx, root)
	require.NoError(t, err)
	narrowed := boundaryRuntimeNarrowing(registered)
	checkRPC := iamv1.InternalIAMService_Check_FullMethodName
	require.True(t, narrowed[checkRPC])
	lawful, lawfulErrors := checkCallerBoundaryDeclarations(p, registered, narrowed)
	require.Empty(t, lawfulErrors)
	delete(narrowed, checkRPC)
	without, withoutErrors := checkCallerBoundaryDeclarations(p, registered, narrowed)
	require.Len(t, withoutErrors, 1)
	require.Contains(t, withoutErrors[0], checkRPC)
	require.Contains(t, withoutErrors[0], "internal/apps/kaname/api/internal_iam/handler.go:")
	require.Len(t, without, len(lawful)-1)
	matched := false
	for read := range lawful {
		if read.RPC == checkRPC {
			matched = true
			require.NotContains(t, without, read)
		}
	}
	require.True(t, matched, "lawful twin must approve the Check reader")
	t.Log(withoutErrors[0])
}
