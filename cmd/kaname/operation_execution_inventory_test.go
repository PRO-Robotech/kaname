// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	apiv1 "github.com/PRO-Robotech/corelib/api/corelib/api/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

var operationInventoryRoots = []struct{ path, label string }{
	{"internal/apps/kaname/api", "api"}, {"internal/apps/kaname/shared", "shared"},
	{"internal/apps/kaname/modulecatalog", "modulecatalog"}, {"internal/repo/kaname/pg", "pg"}, {"cmd/kaname", "cmd"},
}

// Keep the call census separate from the prose. It is bidirectional: removal,
// a new writer, or a duplicate call all require review of the actual route.
var operationInventoryCalls = map[string]string{
	"operations.NewFromContext": "new", "operations.Run": "core-run", "operations.RunSync": "core-sync",
	"shared.RunOperation": "async", "shared.RunResourceDeletion": "deletion",
	"shared.runWithOperationTerminalGuard": "guarded-run",
	"shared.PrepareFederationOperation":    "provider-admission",
	"shared.StartOperation":                "sync", "shared.RunCredentialIssue": "credential",
	"shared.AdmitResourceCreation": "create-proof", "admitProjectChange": "project-proof",
	"createSignedUserOperation": "signed-admit", "shared.DoWithOperationTx": "effect-tx",
	"shared.DoWithOperationTxVoid": "effect-tx-void", "shared.RecordOperationEffect": "effect",
	"shared.RecordOperationResult": "result", "shared.RecordOperationFailure": "failure",
	"shared.RecordOperationCutoff": "cutoff", "shared.RecordIssue": "issue",
	"shared.ConfirmOperationResult":       "confirm",
	"shared.ConfirmOperationFailure":      "confirm-failure",
	"shared.ConfirmOperationCancellation": "confirm-cancellation",
	"shared.doWithWriteTx":                "write-tx",
	"shared.RollbackOperationAttempt":     "operation-rollback",
	"shared.ObserveOperationCleanup":      "observe-cleanup",
}

type operationInventoryBody struct {
	calls    []string
	wiring   []string
	flow     []string
	literals []string
	refs     []string
	request  string
}

type operationInventorySource struct {
	functions map[string]operationInventoryBody
	metadata  map[string]bool
}

type operationInventoryRPC struct {
	metadata, response, lane, request string
}

func TestOperationExecutionInventory(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "docs", "engineering", "architecture", "active-active-operation-inventory.md"))
	if err != nil {
		t.Fatal(err)
	}
	unit := operationInventorySource{functions: map[string]operationInventoryBody{}, metadata: map[string]bool{}}
	for _, dir := range operationInventoryRoots {
		err := filepath.WalkDir(filepath.Join(root, dir.path), func(path string, item fs.DirEntry, err error) error {
			if err != nil || item.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			return unit.addFile(filepath.ToSlash(rel), nil)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	declared := operationInventoryDescriptorRoutes(t)
	documented := operationInventoryDocumentRoutes(t, string(raw))
	for _, issue := range checkOperationInventoryRoutes(declared, documented, unit.metadata) {
		t.Error(issue)
	}
	asyncRPC, syncRPC := 0, 0
	for route, spec := range documented {
		if strings.Contains(spec.lane, "A") {
			asyncRPC++
		}
		if strings.Contains(spec.lane, "S") {
			syncRPC++
		}
		service, method, _ := strings.Cut(route, ".")
		listener := "registerPublicServices"
		if strings.HasPrefix(service, "Internal") {
			listener = "registerInternalServices"
		}
		site := "cmd/grpc_register.go#" + listener
		if !slices.Contains(unit.functions[site].calls, "iamv1.Register"+service+"Server") {
			t.Errorf("%s has no registration on %s", service, listener)
		}
		if wire, known := declared[route]; known && !operationInventoryHandlerWired(unit.functions, method, wire.request) {
			t.Errorf("%s has no concrete handler reaching its operation use case", route)
		}
	}
	if asyncRPC != 40 || syncRPC != 24 || len(declared) != 62 || len(unit.metadata) != 60 {
		t.Errorf("RPC census is %d async, %d sync, %d distinct routes and %d metadata types", asyncRPC, syncRPC, len(declared), len(unit.metadata))
	}
	if slices.Contains(unit.functions["cmd/grpc_register.go#registerInternalServices"].calls, "operationpb.RegisterOperationServiceServer") {
		t.Error("the public OperationService is registered on the internal listener")
	}
	migration, err := os.ReadFile(filepath.Join(root, operationInventoryEffectMigration))
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range checkOperationInventoryEffectSQL(string(migration)) {
		t.Error(issue)
	}
	for site := range operationInventoryCriticalFlow {
		if _, present := unit.functions[site]; !present {
			t.Errorf("%s: missing transaction path", site)
		}
	}
	boundaries := append(slices.Clone(operationInventoryBoundaries), operationInventoryEffects...)
	for _, issue := range checkOperationInventoryBodies(unit.functions, operationInventorySites, boundaries) {
		t.Error(issue)
	}
}

func operationInventoryDescriptorRoutes(t *testing.T) map[string]operationInventoryRPC {
	t.Helper()
	out := map[string]operationInventoryRPC{}
	protoregistry.GlobalFiles.RangeFilesByPackage("kaname.cloud.iam.v1", func(file protoreflect.FileDescriptor) bool {
		services := file.Services()
		for i := 0; i < services.Len(); i++ {
			service := services.Get(i)
			methods := service.Methods()
			for j := 0; j < methods.Len(); j++ {
				method := methods.Get(j)
				if method.Output().FullName() != "corelib.operation.Operation" {
					continue
				}
				name := string(service.Name()) + "." + string(method.Name())
				contract, ok := proto.GetExtension(method.Options(), apiv1.E_Operation).(*apiv1.Operation)
				if !ok || contract.GetMetadata() == "" || contract.GetResponse() == "" {
					t.Errorf("%s has no operation contract", name)
					continue
				}
				out[name] = operationInventoryRPC{metadata: contract.GetMetadata(), response: contract.GetResponse(), request: string(method.Input().Name())}
			}
		}
		return true
	})
	return out
}

func operationInventoryDocumentRoutes(t *testing.T, text string) map[string]operationInventoryRPC {
	t.Helper()
	out := map[string]operationInventoryRPC{}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		columns := strings.Split(strings.Trim(line, "|"), "|")
		if len(columns) != 7 {
			t.Fatalf("inventory row has %d columns: %s", len(columns), line)
		}
		for i := range columns {
			columns[i] = strings.Trim(strings.TrimSpace(columns[i]), "`")
			if columns[i] == "" {
				t.Fatalf("empty column for %s", columns[0])
			}
		}
		if _, exists := out[columns[0]]; exists {
			t.Errorf("route %s is documented twice", columns[0])
		}
		switch columns[3] {
		case "A", "S", "A/S":
		default:
			t.Errorf("unrecognized execution mode for %s: %s", columns[0], columns[3])
		}
		out[columns[0]] = operationInventoryRPC{metadata: columns[1], response: columns[2], lane: columns[3]}
	}
	return out
}

func checkOperationInventoryRoutes(declared, documented map[string]operationInventoryRPC, history map[string]bool) []string {
	var issues []string
	types := map[string]bool{}
	for route, expected := range declared {
		types[expected.metadata] = true
		actual, known := documented[route]
		if !known || actual.metadata != expected.metadata || actual.response != expected.response {
			issues = append(issues, fmt.Sprintf("%s: expected contract %s -> %s", route, expected.metadata, expected.response))
		}
	}
	for route := range documented {
		if _, known := declared[route]; !known {
			issues = append(issues, "unexplained documented route "+route)
		}
	}
	for metadata := range history {
		if !types[metadata] {
			issues = append(issues, "unexplained metadata type "+metadata)
		}
	}
	for metadata := range types {
		if !history[metadata] {
			issues = append(issues, "metadata missing from the reviewed recovery inventory: "+metadata)
		}
	}
	return issues
}

func operationInventoryHandlerWired(source map[string]operationInventoryBody, method, request string) bool {
	for key, body := range source {
		if !strings.HasPrefix(key, "api/") || !strings.HasSuffix(key, "."+method) || body.request != request {
			continue
		}
		if strings.HasPrefix(key, "api/identity_provider/handler.go#Handler.") {
			return slices.Contains(body.calls, "h.executeCommand")
		}
		for _, call := range body.calls {
			for _, entry := range []string{"*.Execute", "*.execute", "*.CreateMembership", "*.changeAccess", "*.apply", "operations.NewFromContext"} {
				if operationInventoryMatch(call, entry) {
					return true
				}
			}
		}
	}
	return false
}

func operationInventoryPath(path string) string {
	for _, root := range operationInventoryRoots {
		if short, ok := strings.CutPrefix(path, root.path+"/"); ok {
			return root.label + "/" + short
		}
	}
	return path
}

func (unit operationInventorySource) addFile(path string, source any) error {
	read := path
	if source == nil {
		read = filepath.Join("..", "..", path)
	}
	file, err := parser.ParseFile(token.NewFileSet(), read, source, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	path = operationInventoryPath(path)
	aliases := map[string]string{}
	for _, spec := range file.Imports {
		imported, _ := strconv.Unquote(spec.Path.Value)
		packages := map[string]string{
			"github.com/PRO-Robotech/corelib/operations":                 "operations",
			"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared": "shared",
		}
		canonical := packages[imported]
		if canonical != "" && spec.Name != nil {
			aliases[spec.Name.Name] = canonical
		}
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Body != nil {
			key := path + "#"
			if fn.Recv != nil {
				key += operationInventorySymbol(fn.Recv.List[0].Type) + "."
			}
			key += fn.Name.Name
			body := operationInventoryNodes(fn.Body, file.Name.Name, aliases)
			if len(operationInventoryCriticalFlow[key]) != 0 {
				body.flow = operationInventoryFlowStatements(fn.Body)
			}
			if fn.Recv != nil && fn.Type.Params.NumFields() == 2 && fn.Type.Results != nil && fn.Type.Results.NumFields() == 2 &&
				operationInventorySymbol(fn.Type.Results.List[0].Type) == "operationpb.Operation" {
				body.request, _ = strings.CutPrefix(operationInventorySymbol(fn.Type.Params.List[1].Type), "iamv1.")
			}
			unit.functions[key] = body
		}
		values, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range values.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok || len(value.Names) != 1 || len(value.Values) != 1 {
				continue
			}
			name := value.Names[0].Name
			unit.functions[path+"#"+name] = operationInventoryNodes(value.Values[0], file.Name.Name, aliases)
			if path == "shared/operation_history.go" && name == "operationKinds" {
				if entries, ok := value.Values[0].(*ast.CompositeLit); ok {
					for _, entry := range entries.Elts {
						if pair, ok := entry.(*ast.KeyValueExpr); ok {
							unit.metadata[operationInventorySymbol(pair.Key)] = true
						}
					}
				}
			}
		}
	}
	return nil
}

func operationInventorySymbol(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.Ident:
		return node.Name
	case *ast.SelectorExpr:
		return operationInventorySymbol(node.X) + "." + node.Sel.Name
	case *ast.BasicLit:
		value, _ := strconv.Unquote(node.Value)
		return value
	case *ast.StarExpr:
		return operationInventorySymbol(node.X)
	case *ast.IndexExpr:
		return operationInventorySymbol(node.X)
	case *ast.IndexListExpr:
		return operationInventorySymbol(node.X)
	case *ast.CallExpr:
		return operationInventorySymbol(node.Fun) + "()"
	}
	return ""
}

func operationInventoryNodes(root ast.Node, pkg string, aliases map[string]string) operationInventoryBody {
	var body operationInventoryBody
	hasWiring := false
	ast.PreorderStack(root, nil, func(node ast.Node, parents []ast.Node) bool {
		switch expr := node.(type) {
		case *ast.CallExpr:
			name := operationInventorySymbol(expr.Fun)
			first, rest, _ := strings.Cut(name, ".")
			if alias := aliases[first]; alias != "" {
				name = alias + "." + rest
			}
			if pkg == "shared" && rest == "" && operationInventoryCalls[pkg+"."+name] != "" {
				name = pkg + "." + name
			}
			if name != "" {
				body.calls = append(body.calls, name)
			}
			kind := operationInventoryCallKind(name)
			hasWiring = hasWiring || kind != "" && kind != "commit"
			switch kind {
			case "effect", "result", "failure", "cutoff", "issue", "commit":
				body.wiring = append(body.wiring, operationInventoryTransactionEdge(kind, expr, parents))
			case "":
			default:
				body.wiring = append(body.wiring, kind)
			}
		case *ast.Ident:
			body.refs = append(body.refs, expr.Name)
		case *ast.BasicLit:
			if expr.Kind == token.STRING {
				body.literals = append(body.literals, operationInventorySymbol(expr))
			}
		}
		return true
	})
	if !hasWiring {
		body.wiring = nil
	}
	return body
}

func operationInventoryCallKind(call string) string {
	if kind := operationInventoryCalls[call]; kind != "" {
		return kind
	}
	parts := strings.Split(call, ".")
	if len(parts) < 2 {
		return ""
	}
	recv, method := parts[len(parts)-2], parts[len(parts)-1]
	switch method {
	case "Commit":
		return "commit"
	case "AdmitRevocation":
		return "revoke-admit"
	}
	if slices.Contains([]string{"opsRepo", "ops", "operations", "workerOps", "terminal"}, recv) {
		switch method {
		case "Create", "CreateWithPrincipal":
			return "admit"
		case "MarkDoneWithMetadata", "MarkError", "MarkDone":
			return method
		}
	}
	return ""
}

type operationInventoryBoundary struct {
	site     string
	calls    []string
	literals []string
	refs     []string
	ordered  []string
}

func checkOperationInventoryBodies(source map[string]operationInventoryBody, expected string, boundaries []operationInventoryBoundary) []string {
	var issues []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(expected), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		site, want := fields[0], fields[1:]
		seen[site] = true
		got := source[site].wiring
		if !slices.Equal(want, got) {
			issues = append(issues, fmt.Sprintf("%s: expected operation wiring %v, found %v", site, want, got))
		}
	}
	for site, body := range source {
		if signature := body.wiring; len(signature) != 0 && !seen[site] {
			issues = append(issues, fmt.Sprintf("%s: unreviewed operation wiring %v", site, signature))
		}
		remaining := body.flow
		for _, step := range operationInventoryCriticalFlow[site] {
			at := slices.Index(remaining, step)
			if at < 0 {
				issues = append(issues, site+": missing ordered transaction step "+step)
				break
			}
			remaining = remaining[at+1:]
		}
	}
	for _, bound := range boundaries {
		body := source[bound.site]
		if prefix, suffix, wildcard := strings.Cut(bound.site, "*"); wildcard {
			for site, candidate := range source {
				if strings.HasPrefix(site, prefix) && strings.HasSuffix(site, suffix) {
					body.calls = append(body.calls, candidate.calls...)
					body.literals = append(body.literals, candidate.literals...)
					body.refs = append(body.refs, candidate.refs...)
				}
			}
		}
		for _, call := range bound.calls {
			if !slices.ContainsFunc(body.calls, func(found string) bool { return operationInventoryMatch(found, call) }) {
				issues = append(issues, bound.site+": missing "+call)
			}
		}
		remaining := body.calls
		for _, call := range bound.ordered {
			at := slices.IndexFunc(remaining, func(found string) bool { return operationInventoryMatch(found, call) })
			if at < 0 {
				issues = append(issues, fmt.Sprintf("%s: missing ordered calls %v", bound.site, bound.ordered))
				break
			}
			remaining = remaining[at+1:]
		}
		for _, ref := range bound.refs {
			if !slices.Contains(body.refs, ref) {
				issues = append(issues, bound.site+": missing reference "+ref)
			}
		}
		for _, required := range bound.literals {
			if !slices.ContainsFunc(body.literals, func(literal string) bool { return strings.Contains(literal, required) }) {
				issues = append(issues, bound.site+": missing SQL guard "+required)
			}
		}
	}
	return issues
}

// A wildcard abstracts a concrete receiver or local variable, not a method.
func operationInventoryMatch(found, want string) bool {
	prefix, suffix, wildcard := strings.Cut(want, "*")
	return found == want || wildcard && strings.HasPrefix(found, prefix) && strings.HasSuffix(found, suffix)
}

const operationInventorySites = `
api/access_binding/create.go#CreateAccessBindingUseCase.Execute new create-proof async
api/access_binding/create.go#CreateAccessBindingUseCase.doCreate effect(w):checked commit(w):checked
api/access_binding/delete.go#DeleteAccessBindingUseCase.Execute new admit async
api/access_binding/delete.go#DeleteAccessBindingUseCase.deleteOnce operation-rollback effect(w):checked commit(w):checked
api/access_binding/revoke.go#RevokeAccessBindingUseCase.Execute new admit async
api/access_binding/revoke.go#RevokeAccessBindingUseCase.doRevoke effect(w):checked commit(w):checked
api/access_binding/update.go#UpdateAccessBindingUseCase.doUpdateRequest effect-tx
api/access_binding/update.go#UpdateAccessBindingUseCase.execute new admit async
api/access_keys/finish_registration.go#FinishRegistrationUseCase.Execute new admit async
api/access_keys/finish_registration.go#FinishRegistrationUseCase.commit effect(w):checked commit(w):checked
api/access_keys/revoke.go#RevokeUseCase.Execute new admit async
api/access_keys/revoke.go#RevokeUseCase.commit result(w):checked commit(w):checked
api/account/create.go#CreateAccountUseCase.Execute new create-proof async
api/account/create.go#CreateAccountUseCase.doCreate effect-tx
api/account/delete.go#DeleteAccountUseCase.Execute new admit deletion
api/account/delete.go#DeleteAccountUseCase.doDelete effect-tx-void
api/account/update.go#UpdateAccountUseCase.Execute new admit async
api/account/update.go#UpdateAccountUseCase.doUpdate effect-tx
api/cluster/grant_admin.go#GrantAdminUseCase.Execute new admit sync MarkError MarkDoneWithMetadata
api/cluster/grant_admin.go#adminOperationResult.confirmed confirm
api/cluster/grant_admin.go#runAdminOperation result(tx):checked@body commit(tx):checked
api/cluster/revoke_admin.go#RevokeAdminUseCase.Execute new admit sync MarkError MarkDoneWithMetadata
api/grant_delegation/create.go#CreateGrantDelegationUseCase.execute new admit async
api/grant_delegation/revoke.go#RevokeGrantDelegationUseCase.Execute new admit async
api/grant_delegation/revoke.go#RevokeGrantDelegationUseCase.revokeOnce operation-rollback effect(w):checked commit(w):checked
api/grant_delegation/revoke_staged.go#applyStagedRevoke effect(w):return
api/grant_delegation/revoke_staged.go#RevokeGrantDelegationUseCase.stagedRevokeOnce operation-rollback commit(w):checked
api/grant_delegation/update.go#UpdateGrantDelegationUseCase.Execute new admit async
api/grant_delegation/writer.go#delegationWriteOnce operation-rollback result(w):checked@+repo.mutation==delegationUpdate effect(w):checked@-repo.mutation==delegationUpdate commit(w):checked
api/grant_delegation/writer.go#doDelegationWriteTx effect-tx confirm
api/group/add_member.go#AddMemberUseCase.Execute new admit async
api/group/add_member.go#AddMemberUseCase.doAdd effect(w):return@u.runAddition#3
api/group/create.go#CreateGroupUseCase.Execute new create-proof async
api/group/create.go#CreateGroupUseCase.doCreate effect(w):return@withGroupLifecycleTx#6
api/group/delete.go#DeleteGroupUseCase.Execute new admit async
api/group/delete.go#DeleteGroupUseCase.doDelete effect(w):return@u.lifecycleWriter.run#5
api/group/remove_member.go#RemoveMemberUseCase.Execute new admit async
api/group/remove_member.go#RemoveMemberUseCase.doRemove effect(w):return@u.membershipWriter.run#4
api/group/update.go#UpdateGroupUseCase.Execute new admit async
api/group/update.go#UpdateGroupUseCase.doUpdate effect(w):return@body
api/interactive_client/operation.go#commitClient MarkError confirm
api/interactive_client/usecases.go#CreateUseCase.Execute new admit sync MarkError MarkDone
api/interactive_client/usecases.go#DeleteUseCase.Execute new admit sync MarkError MarkError MarkDone
api/interactive_client/usecases.go#UpdateUseCase.Execute new admit sync MarkError MarkDone
api/internal_iam/force_logout.go#Handler.ForceLogout new admit sync MarkDoneWithMetadata
api/internal_iam/force_logout.go#Handler.failForceLogout MarkError
api/internal_iam/force_logout.go#Handler.forceLogoutOwnSessions result(w):return@h.commitOwnForceLogout#5 failure(w):return@h.commitOwnForceLogout#5
api/internal_iam/force_logout.go#Handler.resolveForceLogoutCommit MarkError
api/internal_iam/force_logout.go#confirmForceLogoutCommit confirm-failure confirm
api/internal_iam/force_logout.go#Handler.forceLogoutCancellationConfirmed confirm-cancellation
api/module/apply.go#ApplyUseCase.Execute new admit sync MarkError MarkDoneWithMetadata
api/module/apply.go#ApplyUseCase.applyOperation result(tx):return@applier.ApplyWithOperationResult#3 confirm
api/module/catalog_publication.go#PublicationUseCase.apply new admit sync MarkError MarkDoneWithMetadata
api/module/catalog_publication.go#PublicationUseCase.applyOperation result(tx):return@+tracked/record confirm
api/project/create.go#CreateProjectUseCase.Execute new create-proof async
api/project/create.go#CreateProjectUseCase.createWithWriter effect-tx
api/project/delete.go#DeleteProjectUseCase.Execute new project-proof async
api/project/delete.go#DeleteProjectUseCase.doDelete effect-tx-void
api/project/update.go#UpdateProjectUseCase.Execute new project-proof async
api/project/update.go#UpdateProjectUseCase.doUpdate effect-tx
api/resource_metadata/update_usecase.go#updateUseCase.Execute new admit sync MarkError
api/role/authority_policy.go#rolePolicySelection.runPrepared effect-tx effect(w):checked@roleMutationAttempts#3 commit(w):checked@roleMutationAttempts#3
api/role/create.go#CreateRoleUseCase.Execute new create-proof async
api/role/delete.go#DeleteRoleUseCase.Execute new admit async
api/role/delete.go#DeleteRoleUseCase.doDelete effect-tx-void
api/role/update.go#UpdateRoleUseCase.Execute new admit async
api/account/external_issuers.go#UpdateAccountUseCase.executeExternalIssuerChange new provider-admission MarkError MarkError MarkError MarkDone
api/identity_provider/service.go#Handler.executeCommand new provider-admission MarkError MarkError
api/sa_keys/usecases.go#IssueSAKeyUseCase.Execute new admit async credential
api/sa_keys/usecases.go#IssueSAKeyUseCase.commitMapping issue(tx):checked commit(tx):handled
api/sa_keys/usecases.go#RevokeSAKeyUseCase.Execute new admit async
api/sa_keys/usecases.go#RevokeSAKeyUseCase.doRevoke result(tx):checked commit(tx):checked
api/service_account/create.go#CreateServiceAccountUseCase.Execute new create-proof async
api/service_account/create.go#CreateServiceAccountUseCase.createWithWriter effect-tx
api/service_account/delete.go#DeleteServiceAccountUseCase.Execute new admit async
api/service_account/delete.go#DeleteServiceAccountUseCase.doDelete effect-tx-void
api/service_account/set_enabled.go#setEnabledServiceAccountUseCase.Execute new admit async
api/service_account/set_enabled.go#setEnabledServiceAccountUseCase.doSetEnabled effect-tx
api/service_account/update.go#UpdateServiceAccountUseCase.Execute new admit async
api/service_account/update.go#UpdateServiceAccountUseCase.doUpdate effect-tx
api/session_revocations/revoke.go#RevokeUseCase.Execute new revoke-admit sync admit MarkDoneWithMetadata
api/session_revocations/revoke.go#RevokeUseCase.failOperation MarkError
api/user/delete.go#DeleteUserUseCase.Execute new admit deletion
api/user/delete.go#DeleteUserUseCase.doDelete effect-tx-void
api/user/invite.go#InviteUserUseCase.CreateMembership new admit async
api/user/invite.go#InviteUserUseCase.run effect-tx
api/user/remove_from_account.go#RemoveFromAccountUseCase.Execute new admit async
api/user/remove_from_account.go#RemoveFromAccountUseCase.doRemove effect-tx-void
api/user/resend_invite.go#ResendInviteUseCase.Execute new admit async
api/user/resend_invite.go#ResendInviteUseCase.doResend effect-tx
api/user/reset_access_keys.go#ResetAccessKeysUseCase.Execute new admit async
api/user/reset_access_keys.go#ResetAccessKeysUseCase.doReset effect(w):checked commit(w):checked
api/user/reset_second_factor.go#ResetSecondFactorUseCase.Execute admit async
api/user/reset_second_factor.go#ResetSecondFactorUseCase.doReset effect(w):checked commit(w):checked
api/user/reset_second_factor.go#newResetSecondFactorOperation new
api/user/reset_second_factor_signed.go#SignedResetSecondFactorUseCase.Execute signed-admit async
api/user/set_blocked.go#setInviteStatusUseCase.Execute new admit async
api/user/set_blocked.go#setInviteStatusUseCase.doSetInviteStatus effect-tx
api/user/unblock_signed.go#signedUserUnblockUseCase.execute new admit async
api/user/update.go#UpdateUserUseCase.Execute new signed-admit async admit async
api/user/update.go#UpdateUserUseCase.doUpdate effect-tx
api/user_tokens/usecases.go#IssueUserTokenUseCase.Execute new admit credential
api/user_tokens/usecases.go#IssueUserTokenUseCase.commitMapping issue(tx):checked commit(tx):handled
api/user_tokens/usecases.go#RevokeUserTokenUseCase.Execute new admit async
api/user_tokens/usecases.go#RevokeUserTokenUseCase.doRevoke result(tx):checked commit(tx):checked
pg/access_key_registration_writer.go#AccessKeyRegistrationWriter.RegisterAccessKey effect(w.tx):return@executePreparedAttempts#3
pg/account_creation_command.go#stagedAccountCreation.CreateAccount effect(a.Tx):return@executePreparedAttempts#3
pg/account_suspension_command.go#AccountSuspensionControl.complete sync MarkError
pg/account_suspension_command.go#AccountSuspensionControl.execute effect(w.tx):checked@+auditID!=nil commit(w):checked
pg/binding_decision.go#GrantPolicyWriters.bindingDecisionOnce commit(snapshot):checked effect(w):checked commit(w):return
pg/binding_metadata_gen1_writer.go#EnrolledBindingMetadataWriter.updateOnce commit(snapshot):checked effect(w):checked commit(w):checked
pg/binding_withdrawal.go#BindingStageParticipant.withdrawBindingOnce effect(w):checked@-kind==kaname.BindingWithdrawalExpiry commit(w):checked
pg/group_creation_writer.go#enrolledGroupCreation.CreateGroup effect(a.Tx):return@executePreparedAttempts#3
pg/group_metadata_gen1_writer.go#EnrolledGroupMetadataWriter.updateOnce commit(rr):checked effect(tx):checked commit(tx):checked
pg/interactive_client_repo.go#InteractiveClientRepo.CommitClientOperation result(tx):return@pgx.BeginTxFunc#4
pg/invite_decision.go#InviteDecisions.once effect(w):checked commit(w):return
pg/metadata_mutation_operation.go#mirrorMetadataOperation.finish effect(tx):checked
pg/prepared_write.go#runPreparedAttempts observe-cleanup commit(tx):checked@for/immediate
pg/project_creation_gen1_writer.go#enrolledProjectCreation.CreateProject effect(attempt.Tx):return@executePreparedAttempts#3
pg/operation_revocation.go#SessionRevocationsAdapter.commitCutoff result(tx):assigned(err)@+proof.JTI==""/+err==nil commit(tx):handled
pg/operation_revocation.go#SessionRevocationsAdapter.commitJTI result(tx):checked commit(tx):checked
pg/operation_revocation.go#confirmRevocation confirm
pg/reset_second_factor_staged.go#ResetSecondFactorWriter.ApplyOperation effect(tx):return@pgx.BeginTxFunc#4
pg/role_gen1_execute.go#enrolledRoleMutations.execute effect(a.tx):return@executePreparedAttempts#3
pg/sa_key_issue_writer.go#SAKeyIssueWriter.IssueSAKey issue(prepared.tx):return@executePreparedAttempts#3
pg/sa_key_issue_writer.go#SAKeyIssueWriter.IssueProviderRefSAKey issue(prepared.tx):return@executePreparedAttempts#3
pg/sa_key_issue_writer.go#SAKeyIssueWriter.open operation-rollback operation-rollback
pg/workload_federation_repo.go#WorkloadFederationRepo.IssueProviderRefBinding issue(tx):return@r.withProviderBinding#4
pg/workload_federation_repo.go#WorkloadFederationRepo.RevokeProviderRefBinding result(tx):return@r.withProviderBinding#4
pg/workload_federation_repo.go#WorkloadFederationRepo.providerBindingAttempt operation-rollback commit(tx):checked
pg/service_account_creation_writer.go#enrolledServiceAccountCreation.CreateServiceAccount effect(a.Tx):return@executePreparedAttempts#3
pg/user_metadata_operation.go#userAccessLabelsWriter.UpdateUserAccessLabels effect(a.Tx):return@executePreparedAttempts#3
pg/user_token_issue_writer.go#UserTokenIssueWriter.IssueUserToken issue(prepared.tx):return@executePreparedAttempts#3
pg/user_unblock_writer.go#UserUnblockWriter.UnblockUser effect(reserved.tx):return@executePreparedAttempts#3
shared/issue_witness.go#IssueWitness.Resolve confirm
shared/issue_witness.go#RecordIssue result(tx):checked
shared/one_time_issue.go#RunCredentialIssue sync core-sync
shared/one_time_issue.go#issuanceReceipt.complete confirm
shared/operation_deletion.go#RunResourceDeletion async async
shared/operation_execution.go#RunOperation guarded-run guarded-run
shared/operation_execution.go#runWithOperationTerminalGuard core-run observe-cleanup
shared/txworker.go#DoWithWriteTx write-tx
shared/txworker.go#doWithWriteTx operation-rollback commit(w):checked
shared/txworker.go#DoWithOperationTx write-tx effect(w):assigned(err)@doWithWriteTx#3/+err==nil
shared/txworker.go#DoWithOperationTxVoid effect-tx
`

// These edges join functions and SQL that the producer census cannot infer.
// Separate literal checks avoid treating source comments as authorization.
var operationInventoryBoundaries = []operationInventoryBoundary{
	{site: "pg/operation_execution.go#OperationRepo.Cancel", literals: []string{"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)"}},
	{site: "pg/operation_owner.go#cancelOwnerProtocol", literals: []string{"p.singleton AND NOT p.response_review_pending", "p.operation_approved_epoch=p.operation_epoch", "(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)"}},
	{site: "pg/operation_execution.go#executingOperation", literals: []string{"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(l.execution_instance,l.execution_epoch)"}},
	{site: "pg/operation_execution.go#operationExecution.RecordEffect", literals: []string{"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(h.execution_instance,h.execution_epoch)"}},
	{site: "pg/operation_execution_result.go#operationExecution.ConfirmResult", literals: []string{"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)"}},
	{site: "pg/operation_execution_result.go#operationExecution.confirmFailure", literals: []string{
		"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)",
		"(p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)",
		"(o.execution_instance,o.execution_epoch)=($5::uuid,$6::uuid)", "o.execution_effect=$7", "o.execution_token=$2",
		"o.done AND o.error_code=$3 AND o.error_message=$4", "o.execution_review IS NULL",
		"FOR NO KEY UPDATE", "FOR SHARE OF p SKIP LOCKED",
	}},
	{site: "pg/operation_execution_cancel_result.go#operationExecution.ConfirmCancellation", calls: []string{"sameOperationPayload"}, literals: []string{
		"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)",
		"(p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)",
		"o.execution_token=$2 AND (o.execution_instance,o.execution_epoch)=($3::uuid,$4::uuid)",
		"o.execution_effect IS NULL AND o.execution_review IS NULL", "o.created_at=$5 AND o.principal_type=$6 AND o.principal_id=$7 AND o.metadata_type=$8",
		"o.done AND o.error_code=$9 AND o.error_message='operation cancelled' AND o.error_details IS NULL",
		"o.response_type IS NULL AND o.response_data IS NULL", "FOR NO KEY UPDATE", "FOR SHARE OF p SKIP LOCKED",
	}},
	{site: "pg/operation_revocation.go#operationExecution.checkRevocation", literals: []string{"(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(h.execution_instance,h.execution_epoch)"}},
	{site: "pg/operation_recovery.go#lockOperationRecovery", literals: []string{"(operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(execution_instance,execution_epoch)=(SELECT operation_instance,operation_epoch FROM authority)", "(p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", "(p.operation_instance,p.operation_epoch)=(SELECT operation_instance,operation_epoch FROM authority)"}},
	{site: "api/access_binding/create.go#CreateAccessBindingUseCase.doCreate", calls: []string{"u.writeCreatedBinding", "w.Commit"}},
	{site: "cmd/serve.go#runServe", calls: []string{"registerPublicServices", "registerInternalServices"}, ordered: []string{"kanamepg.NewOperationRepo", "opsRepo.WithRevocationAuthority", "startLROReconciler", "buildServices"}},
	{site: "cmd/grpc_register.go#registerPublicServices", calls: []string{"operationpb.RegisterOperationServiceServer", "shared.PublicOperationHandler"}},
	{site: "cmd/recovery.go#sweepOperationRecovery", calls: []string{"repo.RecoverOperation"}},
	{site: "shared/operation_execution.go#StartOperation", calls: []string{"provider.NewOperationExecution", "e.ClaimForExecution", "keepOperationAlive"}},
	{site: "shared/operation_execution.go#RunOperation", ordered: []string{"provider.NewOperationExecution", "shared.runWithOperationTerminalGuard", "runExecution", "shared.runWithOperationTerminalGuard"}},
	{site: "shared/operation_execution.go#runWithOperationTerminalGuard", ordered: []string{"operations.Run", "work", "shared.ObserveOperationCleanup"}, refs: []string{"guardedOperationClaim"}},
	{site: "shared/operation_execution.go#operationTerminalGuard.MarkError", calls: []string{"g.Repo.MarkError"}, refs: []string{"cleanupFailed"}},
	{site: "shared/operation_execution.go#keepOperationAlive", calls: []string{"operationHeartbeat"}},
	{site: "shared/operation_execution.go#operationHeartbeat", calls: []string{"heartbeat.HeartbeatExecution", "e.RenewExecution"}},
	{site: "shared/operation_execution.go#atomicCompletion.HeartbeatExecution", calls: []string{"operationHeartbeat"}},
	{site: "pg/operation_execution_heartbeat.go#operationExecution.HeartbeatExecution", refs: []string{"operationHeartbeatSQL"}, calls: []string{"e.waitForOperationPrimary"}},
	{site: "pg/operation_execution_heartbeat.go#operationHeartbeatSQL", refs: []string{"executingOperation", "renewingOperation"}, literals: []string{"i.live_seal", "o.execution_token=$2", "p.response_review_pending", "t.execution_due_at>t.observed"}},
	{site: "pg/operation_execution_heartbeat.go#waitingForOperationPrimarySQL", literals: []string{"o.execution_due_at=$7", "o.execution_due_at>clock_timestamp()", "p.operation_timeline IS NOT DISTINCT FROM i.primary_timeline", "p.operation_timeline COLLATE \"C\">$6", "o.execution_token=$2", "(o.execution_instance,o.execution_epoch)=($3::uuid,$4::uuid)"}},
	{site: "shared/operation_execution.go#RecordOperationEffect", calls: []string{"e.RecordEffect"}},
	{site: "shared/operation_execution.go#RecordOperationResult", calls: []string{"recorder.RecordResult"}},
	{site: "shared/operation_execution.go#ConfirmOperationResult", calls: []string{"proof.ConfirmResult"}},
	{site: "shared/operation_execution.go#ConfirmOperationFailure", calls: []string{"proof.ConfirmFailure"}},
	{site: "shared/operation_execution.go#ConfirmOperationCancellation", calls: []string{"proof.ConfirmCancellation"}},
	{site: "shared/operation_creation.go#AdmitResourceCreation", calls: []string{"r.AdmitResourceCreation", "repo.Create"}},
	{site: "pg/operation_admission.go#OperationRepo.create", calls: []string{"authzguard.VerifiedPublicPrincipal", "authzguard.ResolveOperationLogin", "shared.OperationCommandAtAdmission"}, ordered: []string{"admitOperation", "r.pool.BeginTx", "admitOperation", "tx.Commit"}},
	{site: "pg/operation_admission.go#admitOperation", ordered: []string{"tx.QueryRow", "tx.Exec"}, refs: []string{"lockAdmissionScopeSQL", "admitOperationSQL"}},
	{site: "pg/operation_admission.go#OperationRepo.AdmitFederationOperation", ordered: []string{"ctx.Value", "r.create"}},
	{site: "shared/operation_reply.go#PrepareFederationOperation", ordered: []string{"txStore.SupportsFederationOperationAdmission", "admission.AdmitFederationOperation", "repo.Create"}},
	{site: "api/identity_provider/service.go#Handler.executeCommand", ordered: []string{"operations.NewFromContext", "shared.PrepareFederationOperation", "h.store.ExecuteExternalIssuerCommandAtomic"}},
	{site: "api/account/external_issuers.go#UpdateAccountUseCase.executeExternalIssuerChange", ordered: []string{"operations.NewFromContext", "shared.PrepareFederationOperation", "atomicStore.ExecuteExternalIssuerCommandAtomic"}},
	{site: "pg/workload_federation_wave4_repo.go#WorkloadFederationRepo.ExecuteExternalIssuerCommandAtomic",
		ordered:  []string{"buildResponse", "tx.Exec", "tx.Exec", "pgx.BeginTxFunc", "req.AdmitOperation", "pgx.BeginFunc", "verifyAuthority", "apply"},
		literals: []string{"UPDATE kaname.operations", "response_type = $3", "response_data = $4", "WHERE id = $1 AND done = false", "INSERT INTO kaname.external_issuer_command_idempotency"}},
	{site: "pg/operation_project_change.go#OperationRepo.AdmitProjectChange", calls: []string{"r.Create", "lockProjectChange"}},
	{site: "pg/operation_execution.go#executingOperation", literals: []string{"FOR NO KEY UPDATE", "NOT p.response_review_pending", "clock_timestamp()"}},
	{site: "pg/operation_execution.go#operationExecution.ClaimForExecution", literals: []string{"a.execution_token IS NULL OR a.execution_token=$2", "a.execution_due_at>a.observed", "a.execution_effect IS NULL"}},
	{site: "pg/operation_execution.go#operationExecution.RecordEffect", calls: []string{"operationEffectTransaction"}, literals: []string{"kaname.record_operation_effect_v1", "execution_token=$2", "FOR NO KEY UPDATE NOWAIT", "execution_due_at>clock_timestamp()", "execution_effect='applied'", "AND own_success"}},
	{site: "pg/operation_execution_result.go#operationExecution.RecordResult", calls: []string{"e.RecordEffect"}, literals: []string{"execution_token=$2", "execution_effect='applied'", "execution_due_at>clock_timestamp()", "response_data=$4"}},
	{site: "pg/operation_execution_result.go#operationExecution.ConfirmResult", literals: []string{"FOR NO KEY UPDATE", "o.execution_token=$2", "o.error_code IS NULL"}},
	{site: "pg/operation_owner.go#operationOwnerReads.owner", calls: []string{"authzguard.ResolveOperationLogin", "operations.OwnerFromPrincipal"}},
	{site: "pg/operation_owner.go#operationOwnerReads.CancelOwned", calls: []string{"r.owner", "tx.QueryRow", "tx.Exec", "tx.Commit", "r.confirmOperationCancelCommit"}, refs: []string{"lockOwnerSQL", "holdOperationScopeSQL", "cancelOwnerSQL", "retryOwnerCancelSQL", "operationCancelCommitEvidence"}},
	{site: "pg/operation_cancel_commit.go#operationOwnerReads.confirmOperationCancelCommit", ordered: []string{"conn.Hijack", "r.pool.QueryRow", "actual.confirms"}, refs: []string{"operationCancelCommitEvidence"}},
	{site: "pg/operation_cancel_commit.go#operationCancelCommitEvidence", refs: []string{"operationOwnerPredicate"}, literals: []string{"pg_catalog.pg_current_xact_id_if_assigned()", "pg_catalog.pg_xact_status(@commit_xid::text::xid8)='committed'", "p.operation_approved_epoch=p.operation_epoch", "p.operation_attachment", "p.generation::text", "ROW(p.operation_timeline,EXTRACT(EPOCH FROM pg_catalog.pg_postmaster_start_time()))::text", "SELECT previous_writer FROM kaname.operation_execution_instance", "o.tableoid,o.xmin,o.ctid,a.tableoid,a.xmin,a.ctid", "FOR SHARE OF p SKIP LOCKED"}},
	{site: "pg/operation_owner.go#operationOwnerAdmission", literals: []string{"a.principal_id=@person", "kaname.operation_live_session"}},
	{site: "pg/operation_owner.go#operationAccountVisible", literals: []string{"kaname.operation_instance_matches"}},
	{site: "pg/operation_owner.go#holdOperationScopeSQL", literals: []string{"kaname.operation_hold_active_account"}},
	{site: "pg/operation_owner.go#cancelableOwnerState", literals: []string{"@kind='user'", "NOT o.done", "o.execution_effect IS NULL", "a.proposed AND a.target_generation IS NOT NULL", "o.execution_due_at IS NOT NULL", "o.execution_review IS NULL"}},
	{site: "pg/operation_owner.go#cancelOwnerEligibility", refs: []string{"operationOwnerPredicate", "cancelableOwnerState"}},
	{site: "pg/operation_cancel_commit.go#operationCancellationTerminal", literals: []string{"o.done AND o.error_code=1 AND o.error_message='operation cancelled'", "o.error_details IS NULL", "o.response_type IS NULL AND o.response_data IS NULL", "o.execution_effect IS NULL", "o.execution_due_at IS NOT NULL", "o.execution_review IS NULL"}},
	{site: "pg/operation_cancel_commit.go#operationCancelCommitEvidence", refs: []string{"operationCancellationTerminal"}},
	{site: "pg/operation_owner.go#cancelOwnerSQL", refs: []string{"cancelOwnerEligibility", "cancelOwnerProtocol"}, literals: []string{"UPDATE ONLY kaname.operations", "FOR SHARE OF p SKIP LOCKED"}},
	{site: "pg/operation_owner.go#retryOwnerCancelSQL", refs: []string{"cancelableOwnerState", "operationCancellationTerminal", "operationOwnerPredicate"}, literals: []string{"JOIN ONLY kaname.operation_admissions", "NOT p.response_review_pending", "p.operation_approved_epoch=p.operation_epoch", "SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance"}},
	{site: "pg/operation_recovery.go#lockOperationRecovery", literals: []string{"FOR NO KEY UPDATE SKIP LOCKED", "execution_due_at<=statement_timestamp()", "execution_due_at<=coalesce($3::timestamptz,statement_timestamp())", "NOT p.response_review_pending"}},
	{site: "pg/operation_recovery.go#OperationRepo.RecoverOperation", calls: []string{"decideOperationRecovery", "persistOperationRecovery", "tx.Commit", "*.resumeRevocation", "r.confirmOperationRecoveryCommit"}, refs: []string{"lockOperationRecovery", "readOperationRecovery", "operationRecoveryCommitEvidence"}},
	{site: "pg/operation_recovery_commit.go#OperationRepo.confirmOperationRecoveryCommit", ordered: []string{"conn.Hijack", "r.pool.QueryRow", "actual.confirms"}, refs: []string{"operationRecoveryCommitEvidence"}},
	{site: "pg/operation_recovery_commit.go#operationRecoveryCommitEvidence", literals: []string{"pg_catalog.pg_current_xact_id_if_assigned()", "pg_catalog.pg_xact_status($2::text::xid8)='committed'", "p.operation_approved_epoch=p.operation_epoch", "p.operation_attachment", "p.generation::text", "ROW(p.operation_timeline,EXTRACT(EPOCH FROM pg_catalog.pg_postmaster_start_time()))::text", "SELECT previous_writer FROM kaname.operation_execution_instance", "o.tableoid,o.xmin,o.ctid,a.tableoid,a.xmin,a.ctid", "FOR SHARE OF p SKIP LOCKED"}},
	{site: "pg/operation_recovery.go#decideOperationRecovery", calls: []string{"shared.OperationMetadataKnown", "metadata.UnmarshalNew"}},
	{site: "api/session_revocations/revoke.go#RevokeUseCase.Execute", ordered: []string{"*.AdmitRevocation", "shared.StartOperation", "*.ExecuteRevocation"}, refs: []string{"OperationExecutor", "revocationAdmission", "revocationExecution"}},
	{site: "api/session_revocations/revoke.go#RevokeUseCase.failOperation", ordered: []string{"uc.opsRepo.MarkError", "shared.OperationExecutionFromContext", "confirmation.ConfirmRevocationFailure"}},
	{site: "pg/operation_revocation.go#OperationRepo.AdmitRevocation", ordered: []string{"r.gateway.intent", "tx.QueryRow", "tx.Commit"}, literals: []string{"kaname.operation_revocation_intent_v1"}},
	{site: "pg/operation_revocation.go#SessionRevocationsAdapter.ExecuteRevocation", ordered: []string{"shared.OperationExecutionFromContext", "s.commitCutoff", "s.commitJTI"}},
	{site: "pg/operation_revocation.go#operationExecution.checkRevocation", literals: []string{"execution_token=$2", "FOR NO KEY UPDATE NOWAIT", "kaname.operation_revocation_intent_v1", "NOT p.response_review_pending", "execution_due_at>clock_timestamp()", "CASE WHEN $4 THEN h.execution_effect='cutoff' ELSE h.execution_effect IS NULL END"}},
	{site: "pg/operation_revocation.go#SessionRevocationsAdapter.commitCutoff", ordered: []string{"s.writeCutoffTx", "e.checkRevocation", "shared.RecordOperationResult", "tx.Commit"}, literals: []string{"SET execution_effect='cutoff'", "WHERE id=$1 AND execution_token=$2 AND NOT done AND execution_effect IS NULL AND execution_due_at>clock_timestamp()"}},
	{site: "pg/operation_revocation.go#SessionRevocationsAdapter.commitJTI", ordered: []string{"s.writeJTITx", "e.checkRevocation", "shared.RecordOperationResult", "tx.Commit"}},
	{site: "pg/operation_revocation.go#OperationRepo.resumeRevocation", calls: []string{"r.gateway.roster.ContinuationFingerprint", "writer.writeJTITx"}, literals: []string{"execution_effect='cutoff'", "execution_token=$2::uuid", "done=true", "response_data=$5"}},
}

// These checks attach the operation wiring to the business mutation. Several
// writer profiles share the application callback; closed SQL writers have
// their own effect boundary.
var operationInventoryEffects = []operationInventoryBoundary{
	{site: "api/access_binding/create.go#CreateAccessBindingUseCase.writeCreatedBinding", calls: []string{"w.AccessBindingsW().Insert", "w.AccessBindingsW().InsertSubjects"}},
	{site: "api/access_binding/binding_decision.go#CreateAccessBindingUseCase.doCreateDecision", calls: []string{"runner.RunDelegatedBindingDecision", "u.decisions.RunBindingDecision", "u.writeCreatedBinding"}},
	{site: "api/access_binding/binding_decision.go#CreateAccessBindingUseCase.doEnrolledCreate", calls: []string{"u.enrolled.CreateProtectedBinding"}},
	{site: "api/access_binding/update.go#UpdateAccessBindingUseCase.writeBindingMetadata", calls: []string{"protected.UpdateProtectedBindingMetadata", "w.AccessBindingsW().UpdateLabels", "w.AccessBindingsW().SetDeletionProtection"}},
	{site: "pg/binding_decision.go#GrantPolicyWriters.bindingDecisionOnce", calls: []string{"enrolled.apply", "apply", "shared.RecordOperationEffect", "w.Commit"}},
	{site: "pg/binding_withdrawal.go#BindingStageParticipant.withdrawBindingOnce", calls: []string{"*.DeleteGuarded", "*.revokeGuardedAt", "w.Commit"}},
	{site: "api/access_keys/finish_registration.go#FinishRegistrationUseCase.commit", calls: []string{"w.InsertKey", "emitKeyAudit", "w.Commit"}},
	{site: "api/access_keys/revoke.go#RevokeUseCase.commit", ordered: []string{"w.DeleteOwnedByID", "emitKeyAudit", "shared.RecordOperationResult", "w.Commit"}},
	{site: "pg/access_key_registration_writer.go#AccessKeyRegistrationWriter.RegisterAccessKey", calls: []string{"executePreparedAttempts", "shared.RecordOperationEffect"}, literals: []string{"authority_access_key_registration_execute_v1"}},
	{site: "api/account/create.go#CreateAccountUseCase.doCreate", calls: []string{"w.AccountsW().Insert", "w.ProjectsW().Insert", "w.AccessBindingsW().Insert"}},
	{site: "api/account/delete.go#DeleteAccountUseCase.doDelete", calls: []string{"w.AccountsW().Delete", "w.EmitAuditEvent"}},
	{site: "api/account/update.go#UpdateAccountUseCase.doUpdate", calls: []string{"w.AccountsW().Update", "w.EmitAuditEvent"}},
	{site: "pg/account_suspension_command.go#AccountSuspensionControl.execute", calls: []string{"w.Commit"}, literals: []string{"kaname.account_access_command"}},
	{site: "api/cluster/grant_admin.go#GrantAdminUseCase.doGrant", calls: []string{"runAdminOperation", "uc.grantInTx"}},
	{site: "api/cluster/revoke_admin.go#RevokeAdminUseCase.doRevoke", calls: []string{"runAdminOperation", "uc.revokeInTx"}},
	{site: "api/cluster/grant_admin.go#runAdminOperation", calls: []string{"*.RunAdminDecision", "*.Begin", "shared.RecordOperationResult", "tx.Commit"}},
	{site: "api/grant_delegation/create.go#CreateGrantDelegationUseCase.doCreate", calls: []string{"doDelegationWriteTx", "*.Insert"}},
	{site: "api/grant_delegation/update.go#UpdateGrantDelegationUseCase.doUpdate", calls: []string{"doDelegationWriteTx", "gw.UpdateAxes"}},
	{site: "api/grant_delegation/revoke.go#RevokeGrantDelegationUseCase.revokeOnce", calls: []string{"*.MarkRevoked", "*.WithdrawDelegatedBindings", "w.Commit"}},
	{site: "api/group/create.go#CreateGroupUseCase.doCreate", calls: []string{"*.CreateGroup", "w.GroupsW().Insert", "w.EmitAuditEvent"}},
	{site: "api/group/delete.go#DeleteGroupUseCase.doDelete", calls: []string{"w.GroupsW().Delete", "w.EmitAuditEvent"}},
	{site: "api/group/add_member.go#AddMemberUseCase.doAdd", calls: []string{"w.GroupsW().AddMember", "w.EmitFGARelationWrite"}},
	{site: "api/group/remove_member.go#RemoveMemberUseCase.doRemove", calls: []string{"w.GroupsW().RemoveMember", "w.EmitFGARelationDelete"}},
	{site: "api/group/update.go#UpdateGroupUseCase.doUpdate", calls: []string{"u.enrolledMetadata.UpdateGroupMetadata", "rows.Update", "w.EmitAuditEvent"}},
	{site: "api/internal_iam/force_logout.go#Handler.forceLogoutOwnSessions", ordered: []string{"h.commitOwnForceLogout", "shared.RecordOperationResult", "h.resolveForceLogoutCommit", "h.commitOwnForceLogout", "shared.RecordOperationFailure", "h.resolveForceLogoutCommit"}},
	{site: "api/internal_iam/force_logout.go#Handler.resolveForceLogoutCommit", ordered: []string{"confirmForceLogoutCommit", "h.operations.MarkError", "confirmForceLogoutCommit", "h.unconfirmedForceLogoutTerminal"}},
	{site: "api/internal_iam/force_logout.go#Handler.unconfirmedForceLogoutTerminal", calls: []string{"h.forceLogoutCancellationConfirmed"}},
	{site: "api/internal_iam/force_logout.go#Handler.commitOwnForceLogout", calls: []string{"w.EndOtherSessions", "w.Commit"}},
	{site: "api/interactive_client/usecases.go#CreateUseCase.Execute", calls: []string{"commitClient", "w.Insert"}},
	{site: "api/interactive_client/usecases.go#UpdateUseCase.Execute", calls: []string{"commitClient", "w.Update"}},
	{site: "api/interactive_client/usecases.go#DeleteUseCase.Execute", calls: []string{"commitClient", "w.Delete"}},
	{site: "pg/interactive_client_repo.go#InteractiveClientRepo.CommitClientOperation", calls: []string{"apply", "shared.RecordOperationResult"}},
	{site: "api/module/apply.go#ApplyUseCase.applyOperation", calls: []string{"applier.ApplyWithOperationResult", "applyOperationPayload", "shared.RecordOperationResult", "shared.ConfirmOperationResult"}},
	{site: "api/module/catalog_publication.go#PublicationUseCase.applyOperation", calls: []string{"modulecatalog.ApplyCatalogPublicationWithOperationResult", "publicationResponse", "shared.RecordOperationResult", "shared.ConfirmOperationResult"}},
	{site: "modulecatalog/apply.go#Applier.apply", calls: []string{"a.tx.RunInWriteTx", "a.applyLocked", "record"}},
	{site: "modulecatalog/catalog_publication.go#ApplyCatalogPublicationWithOperationResult", calls: []string{"tx.RunInCatalogPublicationTx", "plan.applyLocked", "record"}, refs: []string{"RevisionRepeat"}},
	{site: "pg/catalog_writer.go#CatalogWriteRepo.RunInWriteTx", calls: []string{"runInstallationTx", "runFullInstallationTx"}},
	{site: "pg/catalog_publication_writer.go#CatalogWriteRepo.RunInCatalogPublicationTx", calls: []string{"runFullInstallationTx", "writer.LockCatalog", "fn"}},
	{site: "pg/installation_authority_writer.go#runInstallationTx", calls: []string{"fn", "tx.Commit"}},
	{site: "pg/installation_authority_writer.go#runFullInstallationTx", calls: []string{"executePreparedAttempts"}},
	{site: "api/project/create.go#CreateProjectUseCase.doCreate", calls: []string{"command.CreateProject", "u.createWithWriter"}},
	{site: "api/project/create.go#CreateProjectUseCase.createWithWriter", calls: []string{"w.ProjectsW().Insert", "w.EmitAuditEvent"}},
	{site: "api/project/delete.go#DeleteProjectUseCase.doDelete", calls: []string{"change", "w.ProjectsW().Delete", "finish"}},
	{site: "api/project/update.go#UpdateProjectUseCase.doUpdate", calls: []string{"change", "w.ProjectsW().Update", "finish"}},
	{site: "api/resource_metadata/update_usecase.go#updateUseCase.Execute", calls: []string{"*.UpdateResourceMetadata"}},
	{site: "pg/metadata_mutation_operation.go#mirrorMetadataOperation.finish", calls: []string{"shared.RecordOperationEffect"}, literals: []string{"SET done=true", "response_data"}},
	{site: "api/role/create.go#CreateRoleUseCase.doCreate", calls: []string{"u.policy.run", "w.RolesW().Insert"}},
	{site: "api/role/update.go#UpdateRoleUseCase.doUpdate", calls: []string{"u.policy.runUpdate", "w.RolesW().UpdateCAS"}},
	{site: "api/role/authority_policy.go#rolePolicySelection.runPrepared", calls: []string{"s.command.ApplyRoleMutation", "shared.DoWithOperationTx", "shared.RecordOperationEffect"}},
	{site: "api/role/delete.go#DeleteRoleUseCase.doDelete", calls: []string{"w.RolesW().Delete", "w.EmitAuditEvent"}},
	{site: "api/sa_keys/usecases.go#IssueSAKeyUseCase.Execute", ordered: []string{"u.opsRepo.Create", "shared.CheckCredentialAdmission", "shared.RunOperation", "shared.WithIssueAdmission", "u.doIssueProviderRef", "u.doIssueFederated"}},
	{site: "api/sa_keys/provider_ref.go#IssueSAKeyUseCase.doIssueProviderRef", ordered: []string{"shared.NewIssueWitness", "u.providerRefWriter.IssueProviderRefSAKey", "witness.Resolve", "u.workloadFed.IssueProviderRefBinding", "witness.Resolve"}},
	{site: "pg/sa_key_issue_writer.go#SAKeyIssueWriter.IssueProviderRefSAKey", ordered: []string{"executePreparedAttempts", "p.waitProviderRefReplacement", "p.open", "prepared.apply", "shared.RecordIssue"}},
	{site: "pg/sa_key_issue_writer.go#SAKeyIssueWriter.open", ordered: []string{"stageSAKeyIssue", "shared.RollbackOperationAttempt", "conn.BeginTx", "shared.RollbackOperationAttempt", "p.enter"}},
	{site: "pg/workload_federation_repo.go#WorkloadFederationRepo.withProviderBinding", ordered: []string{"r.providerBindingAttempt", "r.pool.Exec"}, literals: []string{"FROM kaname.federated_subject_bindings", "FOR UPDATE"}},
	{site: "pg/workload_federation_repo.go#WorkloadFederationRepo.providerBindingAttempt", ordered: []string{"r.pool.BeginTx", "shared.RollbackOperationAttempt", "apply", "tx.Commit"}},
	{site: "pg/workload_federation_repo.go#WorkloadFederationRepo.IssueProviderRefBinding", ordered: []string{"r.withProviderBinding", "checkCurrent", "insertAuditEventTx", "checkCurrent", "shared.RecordIssue"}},
	{site: "pg/workload_federation_repo.go#WorkloadFederationRepo.RevokeProviderRefBinding", ordered: []string{"r.withProviderBinding", "insertInvalidationEventTx", "insertAuditEventTx", "shared.SAKeyRevocationReceipt", "shared.RecordOperationResult"}},
	{site: "api/sa_keys/usecases.go#IssueSAKeyUseCase.commitMapping", calls: []string{"u.issueWriter.IssueSAKey", "u.repo.Insert", "shared.RecordIssue"}},
	{site: "api/sa_keys/usecases.go#RevokeSAKeyUseCase.doRevoke", ordered: []string{"u.workloadFed.RevokeProviderRefBinding", "u.repo.DeleteOwnedByID", "u.audit.EmitTx", "shared.SAKeyRevocationReceipt", "shared.RecordOperationResult", "tx.Commit"}},
	{site: "api/service_account/create.go#CreateServiceAccountUseCase.doCreate", calls: []string{"*.CreateServiceAccount", "u.createWithWriter"}},
	{site: "api/service_account/update.go#UpdateServiceAccountUseCase.doUpdate", calls: []string{"w.ServiceAccountsW().Update", "w.EmitAuditEvent"}},
	{site: "api/service_account/delete.go#DeleteServiceAccountUseCase.doDelete", calls: []string{"w.ServiceAccountsW().Delete", "w.EmitAuditEvent"}},
	{site: "api/service_account/set_enabled.go#setEnabledServiceAccountUseCase.doSetEnabled", calls: []string{"w.ServiceAccountsW().SetEnabled", "w.EmitAuditEvent"}},
	{site: "api/user/delete.go#DeleteUserUseCase.doDelete", calls: []string{"w.UsersW().CutOffIdentity", "w.UsersW().Delete"}},
	{site: "api/user/remove_from_account.go#RemoveFromAccountUseCase.doRemove", calls: []string{"w.UsersW().RemoveMembership", "w.EmitAuditEvent"}},
	{site: "api/user/invite.go#InviteUserUseCase.run", calls: []string{"uc.inviteDecisions.RunInviteDecision", "shared.DoWithOperationTx"}},
	{site: "api/user/resend_invite.go#ResendInviteUseCase.doResend", calls: []string{"w.EmitInviteMail"}},
	{site: "api/user/reset_access_keys.go#ResetAccessKeysUseCase.doReset", calls: []string{"w.DeleteAccessKeysOf", "w.EmitAudit", "w.Commit"}},
	{site: "api/user/reset_second_factor.go#ResetSecondFactorUseCase.doReset", calls: []string{"w.RemoveSecondFactor", "w.UpsertCutoff", "w.EmitAudit", "w.Commit"}},
	{site: "api/user/reset_second_factor_signed.go#SignedResetSecondFactorUseCase.Execute", calls: []string{"writer.ApplyOperation"}},
	{site: "api/user/set_blocked.go#setInviteStatusUseCase.doSetInviteStatus", calls: []string{"w.UsersW().SetInviteStatus", "cutOffBlockedIdentity", "w.EmitAuditEvent"}},
	{site: "api/user/unblock_signed.go#signedUserUnblockUseCase.execute", calls: []string{"*.UnblockUser"}},
	{site: "api/user/update.go#UpdateUserUseCase.Execute", calls: []string{"writer.UpdateUserAccessLabels", "u.doUpdate"}},
	{site: "api/user/update.go#UpdateUserUseCase.doUpdate", calls: []string{"w.UsersW().UpdateLabels", "w.EmitAuditEvent"}},
	{site: "api/user_tokens/usecases.go#IssueUserTokenUseCase.commitMapping", calls: []string{"u.writer.IssueUserToken", "u.repo.InsertForActiveOwner", "shared.RecordIssue"}},
	{site: "api/user_tokens/usecases.go#RevokeUserTokenUseCase.doRevoke", ordered: []string{"u.repo.DeleteOwnedByID", "u.audit.EmitTx", "shared.RecordOperationResult", "tx.Commit"}},
}

func TestOperationExecutionInventoryRejectsMissingAndExtraWiring(t *testing.T) {
	const effect = "if err = shared.RecordOperationEffect(ctx, w); err != nil {\n\t\treturn nil, shared.MapRepoErrAt(ctx, err)\n\t}"
	const commit = "if err = w.Commit(ctx); err != nil {\n\t\treturn nil, shared.MapRepoErr(err)\n\t}"
	const write = "created, err := u.writeCreatedBinding(ctx, w, b, actor, false)\n\tif err != nil {\n\t\treturn nil, err\n\t}"
	const secondWriter = "other, openErr := u.repo.Writer(ctx)\n\tif openErr != nil {\n\t\treturn nil, openErr\n\t}\n\tdefer func() { _ = other.Rollback(context.WithoutCancel(ctx)) }()\n\t"
	for _, check := range []struct {
		name, path, function, before, after, finding string
	}{
		{
			name: "provider binding without its receipt", path: "internal/repo/kaname/pg/workload_federation_repo.go", function: "WorkloadFederationRepo.IssueProviderRefBinding",
			before: "return shared.RecordIssue(ctx, tx, saved)", after: "return nil", finding: "expected operation wiring",
		},
		{
			name: "provider revoke loses receipt", path: "internal/repo/kaname/pg/workload_federation_repo.go", function: "WorkloadFederationRepo.RevokeProviderRefBinding",
			before: "return shared.RecordOperationResult(ctx, tx, nil, reply)", after: "return nil", finding: "expected operation wiring",
		},
		{
			name: "provider command without admission", path: "internal/repo/kaname/pg/workload_federation_wave4_repo.go", function: "WorkloadFederationRepo.ExecuteExternalIssuerCommandAtomic",
			before: "req.AdmitOperation(context.WithValue(", after: "fakeAdmission(context.WithValue(", finding: "missing ordered calls",
		},
		{
			name: "provider command loses response", path: "internal/repo/kaname/pg/workload_federation_wave4_repo.go", function: "WorkloadFederationRepo.ExecuteExternalIssuerCommandAtomic",
			before: "response_data = $4", after: "response_data = NULL", finding: "missing SQL guard",
		},
		{
			name: "unfenced dispatch", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.Execute",
			before: "shared.RunOperation(ctx, u.opsRepo, op.ID,", after: "operations.Run(ctx, u.opsRepo, op.ID,", finding: "expected operation wiring",
		},
		{
			name: "bypass terminal guard", path: "internal/apps/kaname/shared/operation_execution.go", function: "RunOperation",
			before: "runWithOperationTerminalGuard(ctx, e, id,", after: "operations.Run(ctx, e, id,", finding: "expected operation wiring",
		},
		{
			name: "dispatcher drops cleanup outcome", path: "internal/apps/kaname/shared/operation_execution.go", function: "runWithOperationTerminalGuard",
			before: "ObserveOperationCleanup(worker, err)", after: "ObserveOperationCleanup(worker, nil)", finding: "missing ordered transaction step ObserveOperationCleanup(worker, err)",
		},
		{
			name: "unconditional terminal failure", path: "internal/apps/kaname/shared/operation_execution.go", function: "operationTerminalGuard.MarkError",
			before: "if g.cleanupFailed {", after: "if false {", finding: "missing reference cleanupFailed",
		},
		{
			name: "cleanup marker is dropped during panic", path: "internal/apps/kaname/shared/operation_rollback.go", function: "RollbackOperationAttempt",
			before: "if !confirmed {", after: "if confirmed {", finding: "missing ordered transaction step if !confirmed",
		},
		{
			name: "SA issue ignores failed write rollback", path: "internal/repo/kaname/pg/sa_key_issue_writer.go", function: "SAKeyIssueWriter.open",
			before: "err = shared.RollbackOperationAttempt(ctx, tx, err)", after: "_ = shared.RollbackOperationAttempt(ctx, tx, err)", finding: "missing ordered transaction step err = shared.RollbackOperationAttempt",
		},
		{
			name: "cleanup canceled with caller", path: "internal/apps/kaname/shared/operation_rollback.go", function: "RollbackOperationAttempt",
			before: "context.WithoutCancel(ctx), 5*time.Second", after: "ctx, 5*time.Second", finding: "missing ordered transaction step cleanup, cancel",
		},
		{
			name: "recovery walks new deadlines forever", path: "internal/repo/kaname/pg/operation_recovery.go", function: "lockOperationRecovery",
			before: "AND execution_due_at<=coalesce($3::timestamptz,statement_timestamp())", after: "", finding: "missing SQL guard execution_due_at<=coalesce(",
		},
		{
			name: "cutoff confirmation checks the partial outcome phase", path: "internal/repo/kaname/pg/operation_execution_result.go", function: "operationExecution.ConfirmRevocationFailure",
			before: `return e.confirmFailure(ctx, cause, "cutoff")`, after: `return e.confirmFailure(ctx, cause, "applied")`, finding: "missing ordered transaction step",
		},
		{
			name: "cancel read needs the original attempt", path: "internal/repo/kaname/pg/operation_execution_cancel_result.go", function: "operationExecution.ConfirmCancellation",
			before: "o.execution_token=$2 AND ", after: "", finding: "missing SQL guard o.execution_token=",
		},
		{
			name: "copied authority can confirm", path: "internal/repo/kaname/pg/operation_execution_result.go", function: "operationExecution.ConfirmResult",
			before: "AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", after: "", finding: "missing SQL guard (p.operation_instance,p.operation_timeline)=",
		},
		{
			name: "stale epoch can claim", path: "internal/repo/kaname/pg/operation_execution.go", function: "executingOperation",
			before: "(p.operation_instance,p.operation_epoch)=(l.execution_instance,l.execution_epoch)", after: "true", finding: "missing SQL guard (p.operation_instance,p.operation_epoch)=",
		},
		{
			name: "promoted replica invents an interrupted outcome", path: "internal/repo/kaname/pg/operation_recovery.go", function: "lockOperationRecovery",
			before: "AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", after: "", finding: "missing SQL guard (p.operation_instance,p.operation_timeline)=",
		},
		{
			name: "restore settles unknown debt", path: "internal/repo/kaname/pg/operation_recovery.go", function: "lockOperationRecovery",
			before: "(execution_instance,execution_epoch)=(SELECT operation_instance,operation_epoch FROM authority)", after: "true", finding: "missing SQL guard (execution_instance,execution_epoch)=",
		},
		{
			name: "missing admission", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.Execute",
			before: "shared.AdmitResourceCreation(", after: "uncheckedCreate(", finding: "expected operation wiring",
		},
		{
			name: "missing owner predicate", path: "internal/repo/kaname/pg/operation_owner.go", function: "operationOwnerAdmission",
			before: "a.principal_id=@person", after: "true", finding: "missing SQL guard a.principal_id=@person",
		},
		{
			name: "lost cancellation commit lacks confirmation", path: "internal/repo/kaname/pg/operation_owner.go", function: "operationOwnerReads.CancelOwned",
			before: "r.confirmOperationCancelCommit(ctx, conn, args, witness)", after: "false", finding: "missing r.confirmOperationCancelCommit",
		},
		{
			name: "cancellation confirmation lost transaction status", path: "internal/repo/kaname/pg/operation_cancel_commit.go", function: "operationCancelCommitEvidence",
			before: "pg_catalog.pg_xact_status(@commit_xid::text::xid8)='committed'", after: "false", finding: "missing SQL guard pg_catalog.pg_xact_status",
		},
		{
			name: "cancellation ignores commit witness", path: "internal/repo/kaname/pg/operation_cancel_commit.go", function: "operationOwnerReads.confirmOperationCancelCommit",
			before: "actual.confirms(expected)", after: "true", finding: "missing ordered calls",
		},
		{
			name: "recovery ignores commit witness", path: "internal/repo/kaname/pg/operation_recovery_commit.go", function: "OperationRepo.confirmOperationRecoveryCommit",
			before: "actual.confirms(expected)", after: "true", finding: "missing ordered calls",
		},
		{
			name: "recovery loses approved predecessor", path: "internal/repo/kaname/pg/operation_recovery_commit.go", function: "operationRecoveryCommitEvidence",
			before: "SELECT previous_writer FROM kaname.operation_execution_instance", after: "SELECT NULL::text", finding: "missing SQL guard SELECT previous_writer",
		},
		{
			name: "recovery confirmation lost transaction status", path: "internal/repo/kaname/pg/operation_recovery_commit.go", function: "operationRecoveryCommitEvidence",
			before: "pg_catalog.pg_xact_status($2::text::xid8)='committed'", after: "false", finding: "missing SQL guard pg_catalog.pg_xact_status",
		},
		{
			name: "missing attempt predicate", path: "internal/repo/kaname/pg/operation_execution_result.go", function: "operationExecution.RecordResult",
			before: "WHERE id=$1 AND execution_token=$2 AND NOT done", after: "WHERE id=$1 AND NOT done", finding: "missing SQL guard execution_token=$2",
		},
		{
			name: "missing business effect", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: "created, err := u.writeCreatedBinding(ctx, w, b, actor, false)", after: "created, err := fakeBinding()", finding: "missing u.writeCreatedBinding",
		},
		{
			name: "missing proof", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: "if err = shared.RecordOperationEffect(ctx, w); err != nil {", after: "if err = ignoredEffect(ctx, w); err != nil {", finding: "expected operation wiring",
		},
		{
			name: "missing primary confirmation", path: "internal/apps/kaname/api/module/catalog_publication.go", function: "PublicationUseCase.applyOperation",
			before: "shared.ConfirmOperationResult(ctx, metadata, reply)", after: "uncheckedConfirmation(ctx, metadata, reply)", finding: "expected operation wiring",
		},
		{
			name: "second proof", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: "if err = shared.RecordOperationEffect(ctx, w); err != nil {", after: "_ = shared.RecordOperationEffect(ctx, w)\n\tif err = shared.RecordOperationEffect(ctx, w); err != nil {", finding: "expected operation wiring",
		},
		{
			name: "recovery starts before authority", path: "cmd/kaname/serve.go", function: "runServe",
			before: "opsRepo = opsRepo.WithRevocationAuthority(moduleRoster, cfg.AuthN.TrustDomain())\n\tdefer startLROReconciler(ctx, opsRepo, lroRec, logger)()",
			after:  "defer startLROReconciler(ctx, opsRepo, lroRec, logger)()\n\topsRepo = opsRepo.WithRevocationAuthority(moduleRoster, cfg.AuthN.TrustDomain())", finding: "missing ordered calls",
		},
		{
			name: "commit before proof", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: effect + "\n\t" + commit, after: commit + "\n\t" + effect, finding: "found [commit(w):checked effect(w):checked]",
		},
		{
			name: "proof before business effect", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: write + "\n\t" + effect, after: effect + "\n\t" + write, finding: "missing ordered transaction step",
		},
		{
			name: "proof in another transaction", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: effect, after: secondWriter + strings.Replace(effect, "Effect(ctx, w)", "Effect(ctx, other)", 1), finding: "effect(other):checked",
		},
		{
			name: "commit another transaction", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: commit, after: secondWriter + strings.Replace(commit, "w.Commit(ctx)", "other.Commit(ctx)", 1), finding: "commit(other):checked",
		},
		{
			name: "ignored proof error", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: effect, after: "_ = shared.RecordOperationEffect(ctx, w)", finding: "effect(w):ignored",
		},
		{
			name: "ignored proof error from guard", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: effect, after: strings.Replace(effect, "return nil, shared.MapRepoErrAt(ctx, err)", "return nil, nil", 1), finding: "effect(w):handled",
		},
		{
			name: "proof on only one branch", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: effect, after: "if b.ID == \"\" {\n\t\t" + effect + "\n\t}", finding: "effect(w):checked@+b.ID==\"\"",
		},
		{
			name: "shared writer drops callback proof error", path: "internal/apps/kaname/shared/txworker.go", function: "DoWithOperationTx",
			before: "return value, err", after: "return value, nil", finding: "missing ordered transaction step return doWithWriteTx",
		},
		{
			name: "operation uses ordinary transaction cleanup", path: "internal/apps/kaname/shared/txworker.go", function: "DoWithOperationTx",
			before: "}, true)", after: "}, false)", finding: "missing ordered transaction step return doWithWriteTx",
		},
		{
			name: "ordinary write uses operation cleanup", path: "internal/apps/kaname/shared/txworker.go", function: "DoWithWriteTx",
			before: "return doWithWriteTx(ctx, repo, action, false)", after: "return doWithWriteTx(ctx, repo, action, true)", finding: "missing ordered transaction step return doWithWriteTx",
		},
		{
			name: "operation writer discards rollback outcome", path: "internal/apps/kaname/shared/txworker.go", function: "doWithWriteTx",
			before: "resultErr = MapRepoErr(err)", after: "_ = MapRepoErr(err)", finding: "missing ordered transaction step if err := RollbackOperationAttempt",
		},
		{
			name: "staged revoke discards rollback outcome", path: "internal/apps/kaname/api/grant_delegation/revoke_staged.go", function: "RevokeGrantDelegationUseCase.stagedRevokeOnce",
			before: "resultErr = shared.RollbackOperationAttempt(ctx, w, resultErr)", after: "_ = shared.RollbackOperationAttempt(ctx, w, resultErr)", finding: "missing ordered transaction step resultErr",
		},
		{
			name: "prepared writer suppresses receipt error", path: "internal/repo/kaname/pg/prepared_write.go", function: "runPreparedAttempts",
			before: "if err = action(attemptCtx, tx); err != nil {\n\t\t\t\treturn err",
			after:  "if err = action(attemptCtx, tx); err != nil {\n\t\t\t\treturn nil", finding: "missing ordered transaction step",
		},
		{
			name: "prepared writer loses rollback marker", path: "internal/repo/kaname/pg/prepared_write.go", function: "runPreparedAttempts",
			before: "shared.ObserveOperationCleanup(attemptCtx, err)", after: "shared.ObserveOperationCleanup(attemptCtx, nil)", finding: "missing ordered transaction step shared.ObserveOperationCleanup",
		},
		{
			name: "prepared writer retries failed cleanup", path: "internal/repo/kaname/pg/prepared_write.go", function: "preparedRetryable",
			before: "if preparedCleanupFailed(err) {\n\t\treturn false", after: "if preparedCleanupFailed(err) {\n\t\treturn true", finding: "missing ordered transaction step if preparedCleanupFailed",
		},
		{
			name: "isolated writer ignores rejected proof", path: "internal/repo/kaname/pg/operation_execution.go", function: "operationExecution.RecordEffect",
			before: "if !recorded {", after: "if recorded {", finding: "missing ordered transaction step if !recorded",
		},
		{
			name: "expiry skips its separate attempt guard", path: "internal/repo/kaname/pg/binding_withdrawal.go", function: "BindingStageParticipant.withdrawBindingOnce",
			before: "if err = guardExpiryAttempt(ctx, w.tx, id); err != nil {", after: "if err = ctx.Err(); err != nil {", finding: "missing ordered transaction step",
		},
		{
			name: "swapped revocation phases", path: "internal/repo/kaname/pg/operation_revocation.go", function: "SessionRevocationsAdapter.commitCutoff",
			before: "if proof.JTI == \"\" {\n\t\tmeta, reply, err =", after: "if proof.JTI != \"\" {\n\t\tmeta, reply, err =", finding: "assigned(err)@+proof.JTI!=",
		},
		{
			name: "revocation accepts a missing cutoff witness", path: "internal/repo/kaname/pg/operation_revocation.go", function: "SessionRevocationsAdapter.commitCutoff",
			before: "if err == nil && changed.RowsAffected() != 1 {", after: "if err == nil && changed.RowsAffected() > 1 {", finding: "missing ordered transaction step",
		},
		{
			name: "cutoff rollback masks commit outcome", path: "internal/repo/kaname/pg/operation_revocation.go", function: "SessionRevocationsAdapter.commitCutoff",
			before: "committing = true\n\tif err = tx.Commit(ctx); err != nil {\n\t\tif proof.JTI == \"\"",
			after:  "committing = false\n\tif err = tx.Commit(ctx); err != nil {\n\t\tif proof.JTI == \"\"", finding: "missing ordered transaction step committing = true",
		},
		{
			name: "JTI rollback masks commit outcome", path: "internal/repo/kaname/pg/operation_revocation.go", function: "SessionRevocationsAdapter.commitJTI",
			before: "committing = true\n\tif err = tx.Commit(ctx); err != nil {\n\t\treturn confirmRevocation(ctx, meta, reply, err)",
			after:  "if err = tx.Commit(ctx); err != nil {\n\t\tcommitting = true\n\t\treturn confirmRevocation(ctx, meta, reply, err)", finding: "missing ordered transaction step committing = true",
		},
		{
			name: "cutoff confirmation leaves its transaction open", path: "internal/repo/kaname/pg/operation_revocation.go", function: "SessionRevocationsAdapter.commitCutoff",
			before: "if rollbackRevocation(ctx, check) != nil || readErr != nil", after: "if readErr != nil || rollbackRevocation(ctx, check) != nil", finding: "missing ordered transaction step if rollbackRevocation",
		},
		{
			name: "cutoff confirmation ignores its authority", path: "internal/repo/kaname/pg/operation_revocation.go", function: "SessionRevocationsAdapter.commitCutoff",
			before: "readErr = e.checkRevocation(ctx, check, proof, true)", after: "readErr = nil", finding: "missing ordered transaction step readErr = e.checkRevocation",
		},
		{
			name: "revocation confirms on a copied instance", path: "internal/repo/kaname/pg/operation_revocation.go", function: "operationExecution.checkRevocation",
			before: "AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)", after: "", finding: "missing SQL guard (p.operation_instance,p.operation_timeline)=",
		},
		{
			name: "revocation confirms from a stale epoch", path: "internal/repo/kaname/pg/operation_revocation.go", function: "operationExecution.checkRevocation",
			before: "AND (p.operation_instance,p.operation_epoch)=(h.execution_instance,h.execution_epoch)", after: "", finding: "missing SQL guard (p.operation_instance,p.operation_epoch)=",
		},
		{
			name: "revocation confirms against an incomplete restore", path: "internal/repo/kaname/pg/operation_revocation.go", function: "operationExecution.checkRevocation",
			before: "AND NOT p.response_review_pending", after: "", finding: "missing SQL guard NOT p.response_review_pending",
		},
		{
			name: "known commit refusal treated as success", path: "internal/repo/kaname/pg/operation_revocation.go", function: "confirmRevocation",
			before: "return nil, nil, revocationCommitRefusal(cause)", after: "return meta, reply, nil", finding: "missing ordered transaction step if revocationCommitRolledBack",
		},
		{
			name: "revocation failure loses execution identity", path: "internal/apps/kaname/api/session_revocations/revoke.go", function: "RevokeUseCase.Execute",
			before: "context.WithoutCancel(current), 5*time.Second", after: "context.WithoutCancel(ctx), 5*time.Second", finding: "missing ordered transaction step terminal, cancel",
		},
		{
			name: "revocation terminal write keeps caller cancellation", path: "internal/apps/kaname/api/session_revocations/revoke.go", function: "RevokeUseCase.Execute",
			before: "uc.failOperation(terminal, op.ID, err)", after: "uc.failOperation(current, op.ID, err)", finding: "missing ordered transaction step return nil, uc.failOperation",
		},
		{
			name: "catalog repeat skips proof", path: "internal/apps/kaname/modulecatalog/catalog_publication.go", function: "ApplyCatalogPublicationWithOperationResult",
			before: "model = plan.Model\n\t\t} else {", after: "model = plan.Model\n\t\t\treturn nil\n\t\t} else {", finding: "missing ordered transaction step",
		},
		{
			name: "second commit", path: "internal/apps/kaname/api/access_binding/create.go", function: "CreateAccessBindingUseCase.doCreate",
			before: commit, after: "_ = w.Commit(ctx)\n\t" + commit, finding: "expected operation wiring",
		},
	} {
		t.Run(check.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", check.path))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), check.before) {
				t.Fatalf("control does not change %s#%s", check.path, check.function)
			}
			site := operationInventoryPath(check.path) + "#" + check.function
			var expected string
			for _, line := range strings.Split(operationInventorySites, "\n") {
				if strings.HasPrefix(line, site+" ") {
					expected = line
					break
				}
			}
			var boundaries []operationInventoryBoundary
			for _, bound := range append(slices.Clone(operationInventoryBoundaries), operationInventoryEffects...) {
				if bound.site == site {
					boundaries = append(boundaries, bound)
				}
			}
			lint := func(text string) []string {
				t.Helper()
				unit := operationInventorySource{functions: map[string]operationInventoryBody{}, metadata: map[string]bool{}}
				if err := unit.addFile(check.path, text); err != nil {
					t.Fatal(err)
				}
				return checkOperationInventoryBodies(map[string]operationInventoryBody{site: unit.functions[site]}, expected, boundaries)
			}
			if issues := lint(string(raw)); len(issues) != 0 {
				t.Fatalf("unmodified control failed: %v", issues)
			}
			issues := lint(strings.Replace(string(raw), check.before, check.after, 1))
			if !slices.ContainsFunc(issues, func(issue string) bool { return strings.Contains(issue, check.finding) }) {
				t.Fatalf("control missed %q, found %v", check.finding, issues)
			}
		})
	}
}

func TestOperationExecutionInventoryRejectsUnknownMetadata(t *testing.T) {
	const source = "internal/apps/kaname/shared/operation_history.go"
	raw, err := os.ReadFile(filepath.Join("..", "..", source))
	if err != nil {
		t.Fatal(err)
	}
	const declaration = "var operationKinds = map[string]operationKind{"
	changed := strings.Replace(string(raw), declaration, declaration+"\n\t\"UnexplainedMetadata\": {},", 1)
	if changed == string(raw) {
		t.Fatal("metadata control made no change")
	}
	routes := operationInventoryDescriptorRoutes(t)
	unit := operationInventorySource{functions: map[string]operationInventoryBody{}, metadata: map[string]bool{}}
	if err := unit.addFile(source, changed); err != nil {
		t.Fatal(err)
	}
	if got := checkOperationInventoryRoutes(routes, routes, unit.metadata); !slices.Contains(got, "unexplained metadata type UnexplainedMetadata") {
		t.Fatalf("unknown type passed the inventory: %v", got)
	}
}
