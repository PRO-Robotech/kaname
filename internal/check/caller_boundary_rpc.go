// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"
)

const boundaryGRPC = "google.golang.org/grpc"
const boundaryGRPCServer = "github.com/PRO-Robotech/corelib/grpcsrv"

type boundaryRPC struct {
	Wire, Listener string
	Method         *types.Func
	Position       token.Position
}

// callerBoundaryRPCs читает типизированные дескрипторы сервисов двух
// слушателей. Условная регистрация учитывает все доступные ей RPC.
func callerBoundaryRPCs(p *surfaceProgram) ([]boundaryRPC, error) {
	if p == nil || p.root == nil {
		return nil, fmt.Errorf("RPC registration has no typed cmd/kaname package")
	}
	root := p.root
	entry := boundaryFunction(p, root.types.Scope().Lookup("main"))
	serve := boundaryFunction(p, root.types.Scope().Lookup("runServe"))
	if serve.decl == nil || len(boundaryCalls(entry, func(fn *types.Func) bool { return fn == serve.fn })) != 1 {
		return nil, fmt.Errorf("RPC registration cannot resolve main's startup path")
	}
	build := root.types.Scope().Lookup("buildServices")
	seen := map[[2]string]bool{}
	var roots []boundaryRPC
	for _, listener := range []struct{ name, register, registrar, address string }{
		{"public", "registerPublicServices", "Registrar", "listener"},
		{"internal", "registerInternalServices", "internalRegistrar", "internalListener"},
	} {
		mount := boundaryFunction(p, root.types.Scope().Lookup(listener.register))
		sites := boundaryCalls(serve, func(fn *types.Func) bool { return fn == mount.fn })
		if mount.decl == nil || len(sites) != 1 || !boundaryStartupMount(p, serve, sites[0], listener.registrar, listener.address) {
			return nil, fmt.Errorf("RPC registration cannot resolve the served %s listener", listener.name)
		}
		services, _ := boundaryObject(root, sites[0].Args[1]).(*types.Var)
		initializer := boundaryAssignedCall(serve, services)
		if initializer == nil || calleeFunc(root, initializer) != build || initializer.Pos() >= sites[0].Pos() {
			return nil, fmt.Errorf("RPC registration cannot resolve buildServices for the %s listener", listener.name)
		}
		params := mount.fn.Signature().Params()
		registrations := boundaryRegistrarUses(mount, params.At(0))
		if len(registrations) == 0 {
			return nil, fmt.Errorf("RPC registration cannot enumerate uses of the %s registrar", listener.name)
		}
		for _, call := range registrations {
			pos := p.fset.Position(call.Pos())
			if len(call.Args) != 2 || boundaryObject(root, call.Args[0]) != params.At(0) {
				return nil, fmt.Errorf("%s: unrecognized %s registrar arguments", pos, listener.name)
			}
			generated := boundaryFunction(p, calleeFunc(root, call))
			rpcs, err := boundaryDescriptorRPCs(p, generated, mount, call.Args[1])
			if err != nil {
				return nil, fmt.Errorf("%s: %s RPC registration: %w", pos, listener.name, err)
			}
			for wire, method := range rpcs {
				key := [2]string{listener.name, wire}
				if seen[key] {
					return nil, fmt.Errorf("%s: duplicate %s registration for %s", pos, listener.name, wire)
				}
				seen[key] = true
				roots = append(roots, boundaryRPC{Wire: wire, Listener: listener.name, Method: method, Position: p.fset.Position(method.Pos())})
			}
		}
	}
	slices.SortFunc(roots, func(a, b boundaryRPC) int {
		if order := strings.Compare(a.Listener, b.Listener); order != 0 {
			return order
		}
		return strings.Compare(a.Wire, b.Wire)
	})
	return roots, nil
}

type boundaryRPCBody struct {
	fn *types.Func
	*surfaceSrcPkg
	decl *ast.FuncDecl
}

func boundaryFunction(p *surfaceProgram, obj types.Object) boundaryRPCBody {
	fn, ok := obj.(*types.Func)
	if !ok || fn.Pkg() == nil {
		return boundaryRPCBody{}
	}
	sp := p.byPath[fn.Pkg().Path()]
	if sp != nil {
		for _, file := range sp.files {
			for _, node := range file.Decls {
				if decl, ok := node.(*ast.FuncDecl); ok && decl.Body != nil && sp.info.Defs[decl.Name] == fn.Origin() {
					return boundaryRPCBody{fn.Origin(), sp, decl}
				}
			}
		}
	}
	return boundaryRPCBody{fn: fn}
}

func boundaryObject(sp *surfaceSrcPkg, expr ast.Expr) types.Object {
	switch expr := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return sp.info.ObjectOf(expr)
	case *ast.SelectorExpr:
		return sp.info.Uses[expr.Sel]
	}
	return nil
}

func boundaryOwnBody(body boundaryRPCBody, visit func(ast.Node)) {
	if body.decl == nil {
		return
	}
	var walk func(ast.Node) bool
	walk = func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		if branch, ok := n.(*ast.IfStmt); ok {
			if condition := body.info.Types[branch.Cond].Value; condition != nil && condition.Kind() == constant.Bool {
				if branch.Init != nil {
					ast.Inspect(branch.Init, walk)
				}
				if constant.BoolVal(condition) {
					ast.Inspect(branch.Body, walk)
				} else if branch.Else != nil {
					ast.Inspect(branch.Else, walk)
				}
				return false
			}
		}
		visit(n)
		return true
	}
	ast.Inspect(body.decl.Body, walk)
}

func boundaryCalls(body boundaryRPCBody, include func(*types.Func) bool) []*ast.CallExpr {
	var calls []*ast.CallExpr
	boundaryOwnBody(body, func(n ast.Node) {
		if call, ok := n.(*ast.CallExpr); ok {
			if fn := calleeFunc(body.surfaceSrcPkg, call); fn != nil && fn.Pkg() != nil && include(fn.Origin()) {
				calls = append(calls, call)
			}
		}
	})
	return calls
}

func boundaryRegistrarUses(body boundaryRPCBody, registrar *types.Var) []*ast.CallExpr {
	var calls []*ast.CallExpr
	uses := 0
	boundaryOwnBody(body, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.Ident:
			if body.info.Uses[n] == registrar {
				uses++
			}
		case *ast.CallExpr:
			if len(n.Args) != 0 && boundaryObject(body.surfaceSrcPkg, n.Args[0]) == registrar {
				calls = append(calls, n)
			}
		}
	})
	if uses != len(calls) {
		return nil
	}
	return calls
}

// Переменная получает значение однократно из прямого вызова
// конструктора, в том числе возвращающего несколько результатов.
func boundaryAssignedCall(body boundaryRPCBody, v *types.Var) *ast.CallExpr {
	if v == nil {
		return nil
	}
	var source *ast.CallExpr
	writes := 0
	boundaryOwnBody(body, func(n ast.Node) {
		assignment, ok := n.(*ast.AssignStmt)
		if !ok {
			return
		}
		for i, lhs := range assignment.Lhs {
			if boundaryObject(body.surfaceSrcPkg, lhs) != v {
				continue
			}
			writes++
			if len(assignment.Rhs) == 1 && i == 0 {
				source, _ = ast.Unparen(assignment.Rhs[0]).(*ast.CallExpr)
			} else if len(assignment.Rhs) == len(assignment.Lhs) {
				source, _ = ast.Unparen(assignment.Rhs[i]).(*ast.CallExpr)
			}
		}
	})
	if writes != 1 {
		return nil
	}
	return source
}

func boundaryStartupMount(p *surfaceProgram, serve boundaryRPCBody, call *ast.CallExpr, registrar, listener string) bool {
	if len(call.Args) < 2 || !slices.ContainsFunc(serve.decl.Body.List, func(stmt ast.Stmt) bool {
		statement, ok := stmt.(*ast.ExprStmt)
		return ok && ast.Unparen(statement.X) == call
	}) {
		return false
	}
	wrap, ok := ast.Unparen(call.Args[0]).(*ast.CallExpr)
	if !ok || len(wrap.Args) != 1 {
		return false
	}
	if registrar == "Registrar" && !boundaryRPCCallee(serve.surfaceSrcPkg, wrap, boundaryGRPCServer, "Registrar") ||
		registrar == "internalRegistrar" && !boundaryInternalRegistrar(p, serve, wrap) {
		return false
	}
	server, _ := boundaryObject(serve.surfaceSrcPkg, wrap.Args[0]).(*types.Var)
	creation := boundaryAssignedCall(serve, server)
	if creation == nil || creation.Pos() >= wrap.Pos() || !boundaryRPCCallee(serve.surfaceSrcPkg, creation, boundaryGRPCServer, "NewServer") {
		return false
	}
	uses, known := 0, 1 // `wrap` accounts for the registration use.
	serves := false
	for n := range ast.Preorder(serve.decl.Body) {
		if id, ok := n.(*ast.Ident); ok && serve.info.Uses[id] == server {
			uses++
		}
		if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 2 && boundaryObject(serve.surfaceSrcPkg, call.Args[0]) == server &&
			boundaryRPCCallee(serve.surfaceSrcPkg, call, serve.path, "stopGRPCBounded") {
			known++
		}
		if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 1 && call.Pos() > wrap.Pos() && boundaryRPCCallee(serve.surfaceSrcPkg, call, boundaryGRPC, "Serve") {
			selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
			address, _ := boundaryObject(serve.surfaceSrcPkg, call.Args[0]).(*types.Var)
			if ok && boundaryObject(serve.surfaceSrcPkg, selector.X) == server && address != nil && address.Name() == listener {
				known++
				serves = true
			}
		}
	}
	return serves && uses == known
}

func boundaryInternalRegistrar(p *surfaceProgram, serve boundaryRPCBody, wrap *ast.CallExpr) bool {
	body := boundaryFunction(p, calleeFunc(serve.surfaceSrcPkg, wrap))
	if body.decl == nil || body.fn.Pkg() != serve.types || body.fn.Name() != "internalRegistrar" || len(body.decl.Body.List) != 1 {
		return false
	}
	ret, ok := body.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || body.fn.Signature().Params().Len() != 1 {
		return false
	}
	value := ret.Results[0]
	for range 2 {
		call, ok := ast.Unparen(value).(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !boundaryRPCCallee(body.surfaceSrcPkg, call, boundaryGRPCServer, "Registrar") {
			return false
		}
		value = call.Args[0]
	}
	return boundaryObject(body.surfaceSrcPkg, value) == body.fn.Signature().Params().At(0)
}

func boundaryRPCCallee(sp *surfaceSrcPkg, call *ast.CallExpr, pkg, name string) bool {
	fn := calleeFunc(sp, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == pkg && fn.Name() == name
}

func boundaryDescriptorRPCs(p *surfaceProgram, generated, mount boundaryRPCBody, argument ast.Expr) (map[string]*types.Func, error) {
	calls := boundaryCalls(generated, func(fn *types.Func) bool { return fn.Pkg().Path() == boundaryGRPC && fn.Name() == "RegisterService" })
	if len(calls) != 1 || len(calls[0].Args) != 2 || generated.fn.Signature().Params().Len() != 2 {
		return nil, fmt.Errorf("cannot resolve generated grpc.RegisterService call for %v", generated.fn)
	}
	call := calls[0]
	params := generated.fn.Signature().Params()
	selector, selected := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	address, addressed := ast.Unparen(call.Args[0]).(*ast.UnaryExpr)
	if !selected || boundaryObject(generated.surfaceSrcPkg, selector.X) != params.At(0) ||
		!addressed || address.Op != token.AND || boundaryObject(generated.surfaceSrcPkg, call.Args[1]) != params.At(1) {
		return nil, fmt.Errorf("generated register call does not forward the descriptor and server")
	}
	sp := generated.surfaceSrcPkg
	desc, _ := boundaryObject(sp, address.X).(*types.Var)
	literal := boundaryDescriptor(sp, desc)
	service := boundaryRPCString(sp, boundaryRPCField(literal, "ServiceName"))
	contract, ok := params.At(1).Type().Underlying().(*types.Interface)
	handlerType, typed := types.Unalias(sp.info.TypeOf(boundaryRPCField(literal, "HandlerType"))).(*types.Pointer)
	if service == "" || strings.Contains(service, "/") || !ok || !typed || !types.Identical(handlerType.Elem(), params.At(1).Type()) {
		return nil, fmt.Errorf("cannot resolve grpc.ServiceDesc or server interface")
	}
	receiver := boundaryRPCReceiver(p, mount, argument)
	if receiver == nil || !types.Implements(receiver, contract) {
		return nil, fmt.Errorf("cannot resolve a concrete %s receiver from startup", service)
	}
	methods := map[string]*types.Func{}
	for _, field := range []struct{ list, name string }{{"Methods", "MethodName"}, {"Streams", "StreamName"}} {
		expression := boundaryRPCField(literal, field.list)
		if expression == nil {
			continue
		}
		entries, ok := ast.Unparen(expression).(*ast.CompositeLit)
		if !ok {
			return nil, fmt.Errorf("%s has a nonliteral %s descriptor", service, field.list)
		}
		for _, element := range entries.Elts {
			entry, _ := element.(*ast.CompositeLit)
			name := boundaryRPCString(sp, boundaryRPCField(entry, field.name))
			wire := "/" + service + "/" + name
			adapter := boundaryFunction(p, boundaryObject(sp, boundaryRPCField(entry, "Handler")))
			if name == "" || !token.IsIdentifier(name) || methods[wire] != nil || !boundaryRPCDispatch(adapter, params.At(1).Type(), name, wire, field.list == "Methods") {
				return nil, fmt.Errorf("cannot resolve dispatch for %s", wire)
			}
			method, _, _ := types.LookupFieldOrMethod(receiver, false, sp.types, name)
			body := boundaryFunction(p, method)
			if body.decl == nil || strings.HasPrefix(namedOf(body.fn.Signature().Recv().Type()).Obj().Name(), "Unimplemented") {
				return nil, fmt.Errorf("cannot resolve a production handler for %s", wire)
			}
			methods[wire] = body.fn
		}
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("empty descriptor for %s", service)
	}
	return methods, nil
}

func boundaryDescriptor(sp *surfaceSrcPkg, desc *types.Var) *ast.CompositeLit {
	if desc == nil || !isNamed(desc.Type(), boundaryGRPC, "ServiceDesc") {
		return nil
	}
	for _, file := range sp.files {
		for _, spec := range file.Decls {
			decl, ok := spec.(*ast.GenDecl)
			if !ok || decl.Tok != token.VAR {
				continue
			}
			for _, spec := range decl.Specs {
				value := spec.(*ast.ValueSpec)
				if len(value.Names) == 1 && len(value.Values) == 1 && sp.info.Defs[value.Names[0]] == desc {
					literal, _ := ast.Unparen(value.Values[0]).(*ast.CompositeLit)
					return literal
				}
			}
		}
	}
	return nil
}

func boundaryRPCField(literal *ast.CompositeLit, name string) ast.Expr {
	if literal != nil {
		for _, element := range literal.Elts {
			if field, ok := element.(*ast.KeyValueExpr); ok {
				if key, ok := field.Key.(*ast.Ident); ok && key.Name == name {
					return field.Value
				}
			}
		}
	}
	return nil
}

func boundaryRPCString(sp *surfaceSrcPkg, expr ast.Expr) string {
	if value := sp.info.Types[expr].Value; value != nil && value.Kind() == constant.String {
		return constant.StringVal(value)
	}
	return ""
}

func boundaryRPCDispatch(adapter boundaryRPCBody, contract types.Type, name, wire string, unary bool) bool {
	if adapter.decl == nil || adapter.fn.Signature().Params().Len() < 1 {
		return false
	}
	receiver := adapter.fn.Signature().Params().At(0)
	sp := adapter.surfaceSrcPkg
	dispatches, fullMethods := 0, 0
	for n := range ast.Preorder(adapter.decl.Body) {
		switch expr := n.(type) {
		case *ast.CallExpr:
			if selector, ok := ast.Unparen(expr.Fun).(*ast.SelectorExpr); ok {
				if assertion, ok := ast.Unparen(selector.X).(*ast.TypeAssertExpr); ok && boundaryObject(sp, assertion.X) == receiver && types.Identical(sp.info.TypeOf(assertion.Type), contract) {
					if selector.Sel.Name != name {
						return false
					}
					dispatches++
				}
			}
		case *ast.CompositeLit:
			if isNamed(sp.info.TypeOf(expr), boundaryGRPC, "UnaryServerInfo") {
				if boundaryRPCString(sp, boundaryRPCField(expr, "FullMethod")) != wire {
					return false
				}
				fullMethods++
			}
		}
	}
	return dispatches > 0 && (!unary || fullMethods == 1)
}

func boundaryRPCReceiver(p *surfaceProgram, mount boundaryRPCBody, argument ast.Expr) types.Type {
	typ := mount.info.TypeOf(argument)
	if typ == nil || !types.IsInterface(typ) {
		return typ
	}
	// Регистрация подписки получает интерфейс от сборщика. Единственный
	// результат с реализацией указывает на конструктор службы.
	local, _ := boundaryObject(mount.surfaceSrcPkg, argument).(*types.Var)
	build := boundaryAssignedCall(mount, local)
	if build == nil {
		return nil
	}
	builder := boundaryFunction(p, calleeFunc(mount.surfaceSrcPkg, build))
	var receiver types.Type
	unresolved := false
	boundaryOwnBody(builder, func(n ast.Node) {
		result, ok := n.(*ast.ReturnStmt)
		if !ok {
			return
		}
		if len(result.Results) != builder.fn.Signature().Results().Len() || len(result.Results) == 0 {
			unresolved = true
			return
		}
		value := result.Results[0]
		if boundaryObject(builder.surfaceSrcPkg, value) == types.Universe.Lookup("nil") {
			return
		}
		concrete := builder.info.TypeOf(value)
		variable, _ := boundaryObject(builder.surfaceSrcPkg, value).(*types.Var)
		if concrete == nil || types.IsInterface(concrete) || boundaryAssignedCall(builder, variable) == nil ||
			receiver != nil && !types.Identical(receiver, concrete) {
			unresolved = true
			return
		}
		receiver = concrete
	})
	if unresolved {
		return nil
	}
	return receiver
}
