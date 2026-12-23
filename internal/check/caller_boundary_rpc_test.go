// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	subscriptionv1 "github.com/PRO-Robotech/corelib/api/corelib/subscription"
	"github.com/stretchr/testify/require"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCallerBoundaryRPCRegistrationRejectsSwappedListeners(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	ctx := t.Context()
	_, registered, err := loadFullCallerBoundary(ctx, root)
	require.NoError(t, err)
	for _, want := range []struct{ wire, pkg, method string }{
		{iamv1.InternalIAMService_Check_FullMethodName, "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam", "Check"},
		// The registered receiver must guard every delivery. Registering
		// the embedded Corelib server directly would skip account checks.
		{subscriptionv1.InternalSubscriptionService_Subscribe_FullMethodName, "github.com/PRO-Robotech/kaname/internal/subscriptionjournal", "Subscribe"},
	} {
		index := slices.IndexFunc(registered, func(rpc boundaryRPC) bool { return rpc.Wire == want.wire && rpc.Listener == "internal" })
		require.NotEqual(t, -1, index, "missing internal registration for %s", want.wire)
		require.Equal(t, want.pkg, registered[index].Method.Pkg().Path())
		require.Equal(t, want.method, registered[index].Method.Name())
	}

	// Перечень пакетов и типы те же, что и в контрольном прогоне.
	listing, err := bindingPairListingFor(ctx, root, []string{"cmd/kaname"})
	require.NoError(t, err)
	names, dir, err := listing.sourceFiles(listing.rootPkg, "")
	require.NoError(t, err)
	require.Contains(t, names, "serve.go")
	overlay := t.TempDir()
	const public = "registerPublicServices(publicAdmission.Registrar(grpcSrv),"
	const internal = "registerInternalServices(admission.internalRegistrar(internalSrv),"
	for _, name := range names {
		// #nosec G304 -- the production package listing supplies both path components.
		original, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		if name == "serve.go" {
			source := string(original)
			require.Equal(t, 1, strings.Count(source, public))
			require.Equal(t, 1, strings.Count(source, internal))
			original = []byte(strings.NewReplacer(
				public, "registerPublicServices(publicAdmission.Registrar(internalSrv),",
				internal, "registerInternalServices(admission.internalRegistrar(grpcSrv),",
			).Replace(source))
		}
		require.NoError(t, os.WriteFile(filepath.Join(overlay, name), original, 0o600))
	}
	listing.mu.Lock()
	defer listing.mu.Unlock()
	mutated, err := listing.program(map[string]string{listing.rootPkg: overlay})
	require.NoError(t, err, "swapping both registrars must keep the production package well typed")
	_, err = callerBoundaryRPCs(mutated)
	require.ErrorContains(t, err, "cannot resolve the served public listener")
}
