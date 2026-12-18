// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bytes"
	"fmt"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCallerBoundaryDeclarationControls(t *testing.T) {
	const (
		checkRPC        = iamv1.InternalIAMService_Check_FullMethodName
		registrationRPC = iamv1.InternalIAMService_CheckRegistration_FullMethodName
		lookupRPC       = iamv1.InternalIAMService_LookupSubject_FullMethodName
		lookupBody      = "return h.lookup.Execute(ctx, req)"
		checkSignature  = "func (h *Handler) Check(ctx context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {"
		checkRead       = "if module, recognized := h.readCallerModule(ctx); recognized {"
	)

	handler, load := callerBoundaryHandlerOverlay(t, callerBoundaryPkg)

	judge := func(t *testing.T, changed []byte) []string {
		t.Helper()
		p, registered := load(t, changed)
		_, findings := checkCallerBoundaryDeclarations(p, registered, boundaryRuntimeNarrowing(registered))
		return findings
	}

	t.Run("LookupSubject_needs_its_own_declaration", func(t *testing.T) {
		const read = "_, _ = h.readCallerModule(ctx) // LookupSubject fixture"
		modified := changeCallerBoundarySource(t, handler, lookupBody, read+"\n\t"+lookupBody)
		p, registered := load(t, modified)
		narrowed := boundaryRuntimeNarrowing(registered)
		require.False(t, narrowed[lookupRPC])
		require.True(t, narrowed[checkRPC])
		want := []string{callerBoundaryDiagnostic(t, modified, lookupRPC, read, "readCallerModule",
			"вызов readCallerModule требует собственной декларации зарегистрированного RPC")}
		_, findings := checkCallerBoundaryDeclarations(p, registered, narrowed)
		require.Equal(t, want, findings)
		narrowed[lookupRPC] = true
		_, findings = checkCallerBoundaryDeclarations(p, registered, narrowed)
		require.Equal(t, want, findings)

		// Выдать тестовому чтению отдельную запись и проверить её
		// тем же анализом исходников, что и действующие объявления.
		rpcByMethod := make(map[*types.Func]string, len(registered))
		routes := make(map[*types.Func]boundaryAuthorityRoute)
		for _, rpc := range registered {
			rpcByMethod[rpc.Method] = rpc.Wire
			if rpc.Wire == checkRPC || rpc.Wire == registrationRPC || rpc.Wire == lookupRPC {
				require.Equal(t, "internal", rpc.Listener)
				routes[rpc.Method] = boundaryAuthorityRoute{wire: rpc.Wire, calls: 1}
			}
		}
		require.Len(t, routes, 3)
		sp := p.byPath[callerBoundaryPkg]
		handlerType := sp.types.Scope().Lookup("Handler")
		obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(handlerType.Type()), false, sp.types, callerBoundaryHelper)
		helper, ok := obj.(*types.Func)
		require.True(t, ok)
		roster := p.byPath[callerBoundaryRosterPkg].types.Scope().Lookup("Roster")
		require.NotNil(t, roster)
		allowed, findings := checkBoundaryAuthoritySource(p.fset, p.byPath[callerBoundaryPkg], helper, roster.Type(), routes, rpcByMethod, narrowed)
		require.Empty(t, findings)
		var approved []string
		for _, read := range allowed {
			require.Equal(t, callerBoundaryRoster, read.Producer)
			approved = append(approved, read.RPC)
		}
		require.ElementsMatch(t, []string{checkRPC, registrationRPC, lookupRPC}, approved)
	})

	t.Run("Check_rejects_raw_certificate_read", func(t *testing.T) {
		// Место чтения личности в обработчике Check.
		const proxytuple = "\"github.com/PRO-Robotech/corelib/authz/proxytuple\""
		const read = "_, _ = callerIdentityExperiment.CertIdentityFromContext(ctx)"
		modified := changeCallerBoundarySource(t, handler, proxytuple,
			proxytuple+"\n\tcallerIdentityExperiment \"github.com/PRO-Robotech/corelib/grpcsrv\"")
		modified = changeCallerBoundarySource(t, modified, checkSignature, checkSignature+"\n\t"+read)
		require.Equal(t, []string{callerBoundaryDiagnostic(t, modified, checkRPC, read, "CertIdentityFromContext",
			"обход readCallerModule через grpcsrv.CertIdentityFromContext")}, judge(t, modified))
	})

	t.Run("Check_rejects_interface_roster_read", func(t *testing.T) {
		const read = "_, _ = reader.FromContext(ctx)"
		const reader = "reader := interface { FromContext(context.Context) (moduleidentity.Identity, bool) }(h.modules)"
		modified := changeCallerBoundarySource(t, handler, checkRead, reader+"\n\t"+read+"\n\t"+checkRead)
		require.Equal(t, []string{callerBoundaryDiagnostic(t, modified, checkRPC, read, "FromContext",
			"обход readCallerModule через moduleidentity.Roster.FromContext через интерфейс")}, judge(t, modified))
	})

	t.Run("LookupSubject_cannot_borrow_Check_declaration", func(t *testing.T) {
		const call = "_, _ = h.Check(ctx, &iamv1.CheckRequest{})"
		modified := changeCallerBoundarySource(t, handler, lookupBody, call+"\n\t"+lookupBody)
		require.Equal(t, []string{callerBoundaryDiagnostic(t, modified, lookupRPC, call, "Check",
			"ссылка на (*Handler).Check обходит границу зарегистрированного RPC")}, judge(t, modified))
	})

	t.Run("Check_rejects_unbound_method_value", func(t *testing.T) {
		const captured = "read := h.readCallerModule"
		modified := changeCallerBoundarySource(t, handler, checkRead, captured+"\n\tif module, recognized := read(ctx); recognized {")
		require.ElementsMatch(t, []string{
			callerBoundaryDiagnostic(t, modified, checkRPC, captured, "readCallerModule",
				"readCallerModule разрешён только как прямой синхронный вызов на получателе зарегистрированного RPC"),
			callerBoundaryDiagnostic(t, modified, checkRPC, checkSignature, "Check(",
				"декларация сужение довода Check доменом вызывающего модуля требует 1 прямых вызовов readCallerModule, найдено 0"),
		}, judge(t, modified))
	})
}

func TestCallerBoundaryDirectReaderControls(t *testing.T) {
	const (
		saKeysDir = "internal/apps/kaname/api/sa_keys"
		issueRead = `callerIsServiceAccount := operations.PrincipalFromContext(ctx).Type == "service_account"`
		revoke    = "func (h *Handler) Revoke(ctx context.Context, req *iamv1.RevokeSAKeyRequest) (*operationpb.Operation, error) {"
		newRead   = "_ = operations.PrincipalFromContext(ctx)"
		capture   = "read := operations.PrincipalFromContext"
	)
	handler, load := callerBoundaryHandlerOverlay(t, callerBoundaryModule+"/"+saKeysDir)
	modified := changeCallerBoundarySource(t, handler, revoke, revoke+"\n\t"+newRead)
	modified = changeCallerBoundarySource(t, modified, issueRead, capture+"\n\t"+
		`callerIsServiceAccount := read(ctx).Type == "service_account"`)
	p, registered := load(t, modified)
	_, findings := checkCallerBoundaryDirectReads(p, registered)
	require.ElementsMatch(t, []string{
		callerBoundarySourceDiagnostic(t, saKeysDir, modified, iamv1.SAKeyService_Revoke_FullMethodName+" [public]", newRead, "PrincipalFromContext",
			"нет декларации чтения operations.PrincipalFromContext"),
		callerBoundarySourceDiagnostic(t, saKeysDir, modified, iamv1.SAKeyService_Issue_FullMethodName+" [public]", capture, "PrincipalFromContext",
			"декларация operations.PrincipalFromContext требует прямого синхронного вызова"),
	}, findings)
}

func callerBoundaryHandlerOverlay(t *testing.T, pkg string) ([]byte, func(*testing.T, []byte) (*surfaceProgram, []boundaryRPC)) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	listing, err := bindingPairListingFor(t.Context(), root, []string{"cmd/kaname"})
	require.NoError(t, err)
	names, sourceDir, err := listing.sourceFiles(pkg, "")
	require.NoError(t, err)
	require.Contains(t, names, "handler.go")
	source := make(map[string][]byte, len(names))
	for _, name := range names {
		// #nosec G304 -- the production package listing supplies both path components.
		data, err := os.ReadFile(filepath.Join(sourceDir, name))
		require.NoError(t, err)
		source[name] = data
	}

	load := func(t *testing.T, changed []byte) (*surfaceProgram, []boundaryRPC) {
		t.Helper()
		overlay := t.TempDir()
		for name, data := range source {
			if name == "handler.go" {
				data = changed
			}
			require.NoError(t, os.WriteFile(filepath.Join(overlay, name), data, 0o600))
		}
		listing.mu.Lock()
		defer listing.mu.Unlock()
		p, err := listing.program(map[string]string{pkg: overlay})
		require.NoError(t, err, "the changed production sources must remain well typed")
		registered, err := callerBoundaryRPCs(p)
		require.NoError(t, err)
		return p, registered
	}
	return source["handler.go"], load
}

func changeCallerBoundarySource(t *testing.T, src []byte, from, to string) []byte {
	t.Helper()
	require.Equal(t, 1, bytes.Count(src, []byte(from)), "fixture source anchor %q", from)
	return bytes.Replace(src, []byte(from), []byte(to), 1)
}

func callerBoundaryDiagnostic(t *testing.T, src []byte, rpc, anchor, symbol, reason string) string {
	t.Helper()
	return callerBoundarySourceDiagnostic(t, callerBoundaryDir, src, rpc, anchor, symbol, reason)
}

func callerBoundarySourceDiagnostic(t *testing.T, dir string, src []byte, rpc, anchor, symbol, reason string) string {
	t.Helper()
	fset := token.NewFileSet()
	file := fset.AddFile(dir+"/handler.go", -1, len(src))
	file.SetLinesForContent(src)
	require.Equal(t, 1, bytes.Count(src, []byte(anchor)), "finding source anchor %q", anchor)
	start := bytes.Index(src, []byte(anchor))
	symbolOffset := bytes.Index([]byte(anchor), []byte(symbol))
	require.GreaterOrEqual(t, symbolOffset, 0)
	return fmt.Sprintf("%s %s: %s", file.Position(file.Pos(start+symbolOffset)), rpc, reason)
}
