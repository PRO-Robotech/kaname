// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type boundaryAuthorityRoute struct {
	wire, method, listener string
	intent                 string
	calls                  int
}

type boundaryReader struct {
	Producer string
	Owner    string
	Position token.Position
}

type boundaryRPCRead struct {
	RPC string
	boundaryReader
}

// Объявление указывает RPC, которому нужно читать личность модуля
// через закрытый метод пакета, и объясняет причину чтения.
var callerBoundaryAuthorities = []struct {
	pkg    string
	routes []boundaryAuthorityRoute
}{
	{callerBoundaryPkg, []boundaryAuthorityRoute{
		{iamv1.InternalIAMService_ListModuleRegistrations_FullMethodName, "ListModuleRegistrations", "internal", "ограничение выборки регистраций проверенным модулем", 1},
		{iamv1.InternalIAMService_Check_FullMethodName, "Check", "internal", "сужение довода Check доменом вызывающего модуля", 1},
	}},
	{callerBoundaryModule + "/internal/apps/kaname/api/authorize", []boundaryAuthorityRoute{
		{iamv1.AuthorizeService_Check_FullMethodName, "Check", "", "различение анонимной проверки себя и допуск проверенного модуля к запросу вердикта", 2},
		{iamv1.AuthorizeService_BatchCheck_FullMethodName, "BatchCheck", "", "допуск проверенного модуля к пакетной проверке вердиктов", 1},
		{iamv1.AuthorizeService_ListSubjects_FullMethodName, "ListSubjects", "", "допуск проверенного модуля к запросу списка субъектов", 1},
		{iamv1.AuthorizeService_ExpandRelations_FullMethodName, "ExpandRelations", "", "допуск проверенного модуля к раскрытию отношений", 1},
	}},
}

// checkCallerBoundaryDeclarations сверяет разрешённые вызовы закрытых
// методов чтения личности из зарегистрированных обработчиков.
func checkCallerBoundaryDeclarations(p *surfaceProgram, registered []boundaryRPC, narrowed map[string]bool) (map[boundaryRPCRead]bool, []string) {
	approved := make(map[boundaryRPCRead]bool)
	var findings []string
	rosterPkg := p.byPath[callerBoundaryRosterPkg]
	if rosterPkg == nil {
		return approved, []string{"граница вызывающего: отсутствует пакет moduleidentity"}
	}
	roster, ok := rosterPkg.types.Scope().Lookup("Roster").(*types.TypeName)
	if !ok {
		return approved, []string{"граница вызывающего: отсутствует тип moduleidentity.Roster"}
	}

	rpcByMethod := make(map[*types.Func]string)
	for _, rpc := range registered {
		rpcByMethod[rpc.Method] = rpc.Wire
	}
	for _, authority := range callerBoundaryAuthorities {
		sp := p.byPath[authority.pkg]
		if sp == nil {
			findings = append(findings, fmt.Sprintf("граница вызывающего: отсутствует пакет %s", authority.pkg))
			continue
		}
		handler, ok := sp.types.Scope().Lookup("Handler").(*types.TypeName)
		if !ok {
			findings = append(findings, fmt.Sprintf("граница вызывающего: в %s отсутствует тип Handler", authority.pkg))
			continue
		}
		receiver := types.NewPointer(handler.Type())
		obj, _, _ := types.LookupFieldOrMethod(receiver, false, sp.types, callerBoundaryHelper)
		helper, _ := obj.(*types.Func)
		if !callerBoundaryReceiver(helper, receiver) {
			findings = append(findings, fmt.Sprintf("граница вызывающего: в %s отсутствует метод (*Handler).%s", authority.pkg, callerBoundaryHelper))
			continue
		}

		routes := make(map[*types.Func]boundaryAuthorityRoute)
		for _, rule := range authority.routes {
			matched := false
			for _, rpc := range registered {
				if rpc.Wire != rule.wire {
					continue
				}
				if !callerBoundaryReceiver(rpc.Method, receiver) || rpc.Method.Name() != rule.method ||
					(rule.listener != "" && rpc.Listener != rule.listener) {
					findings = append(findings, fmt.Sprintf("%s %s: зарегистрированный метод %s выходит за границу декларации %s", rpc.Position, rpc.Wire, rpc.Method.FullName(), rule.intent))
					continue
				}
				routes[rpc.Method] = rule
				matched = true
			}
			if !matched {
				findings = append(findings, fmt.Sprintf("%s: нет зарегистрированного (*Handler).%s для декларации %s", rule.wire, rule.method, rule.intent))
			}
		}
		reads, violations := checkBoundaryAuthoritySource(p.fset, sp, helper, roster.Type(), routes, rpcByMethod, narrowed)
		for _, read := range reads {
			approved[read] = true
		}
		findings = append(findings, violations...)
	}
	return approved, findings
}

func checkBoundaryAuthoritySource(fset *token.FileSet, sp *surfaceSrcPkg, helper *types.Func,
	roster types.Type, routes map[*types.Func]boundaryAuthorityRoute, rpcByMethod map[*types.Func]string, narrowed map[string]bool) ([]boundaryRPCRead, []string) {
	receiver := helper.Signature().Recv().Type()
	var findings []string
	var raw []boundaryReader
	calls := make(map[*types.Func]int)
	for _, file := range sp.files {
		for _, decl := range file.Decls {
			var owner *types.Func
			var body *ast.BlockStmt
			label := sp.types.Path()
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner, _ = sp.info.Defs[fn.Name].(*types.Func)
				body = fn.Body
				label = owner.FullName()
				if wire := rpcByMethod[owner]; wire != "" {
					label = wire
				}
			}
			rule := routes[owner]
			ast.PreorderStack(decl, nil, func(node ast.Node, stack []ast.Node) bool {
				ident, ok := node.(*ast.Ident)
				if !ok {
					return true
				}
				target, expr, parents := callerBoundaryReference(sp.info, ident, stack)
				if target == nil {
					return true
				}
				producer := callerBoundaryRawRead(sp.info, expr, target, roster)
				selection := boundaryAuthoritySelection(sp.info, expr)
				var reason string
				switch {
				case target == helper || boundaryAuthorityInterfaceMethod(selection, helper.Name(), receiver):
					switch {
					case rule.wire == "":
						reason = "вызов readCallerModule требует собственной декларации зарегистрированного RPC"
					case target != helper || !boundaryAuthorityOwnMethod(sp, selection, expr, owner) || !callerBoundaryDirectCall(expr, parents, body):
						reason = "readCallerModule разрешён только как прямой синхронный вызов на получателе зарегистрированного RPC"
					default:
						calls[owner]++
						switch {
						case rule.wire == iamv1.InternalIAMService_Check_FullMethodName && !narrowed[rule.wire]:
							reason = "вызов readCallerModule требует декларации сужения аргумента для этого RPC"
						case calls[owner] > rule.calls:
							reason = "лишний вызов readCallerModule для декларации " + rule.intent
						}
					}
				case sp.types.Path() == callerBoundaryPkg && target.Name() == "Check" &&
					(callerBoundaryReceiver(target, receiver) || boundaryAuthorityInterfaceMethod(selection, "Check", receiver)):
					reason = "ссылка на (*Handler).Check обходит границу зарегистрированного RPC"
				case producer == callerBoundaryRoster && owner == helper && selection != nil && selection.Kind() == types.MethodVal &&
					len(selection.Index()) == 1 && callerBoundaryDirectCall(expr, parents, body):
					raw = append(raw, boundaryReader{Producer: producer, Owner: helper.FullName(), Position: fset.PositionFor(ident.Pos(), false)})
					if len(raw) > 1 {
						reason = "лишний прямой вызов " + producer + " в readCallerModule"
					}
				case producer != "":
					reason = "обход readCallerModule через " + producer
				}
				if reason != "" {
					findings = append(findings, fmt.Sprintf("%s %s: %s", fset.PositionFor(ident.Pos(), false), label, reason))
				}
				return true
			})
		}
	}
	if len(raw) == 0 {
		findings = append(findings, fmt.Sprintf("%s %s: отсутствует прямой вызов %s", fset.PositionFor(helper.Pos(), false), helper.FullName(), callerBoundaryRoster))
	}
	var approved []boundaryRPCRead
	for method, rule := range routes {
		if calls[method] < rule.calls {
			findings = append(findings, fmt.Sprintf("%s %s: декларация %s требует %d прямых вызовов readCallerModule, найдено %d", fset.PositionFor(method.Pos(), false), rule.wire, rule.intent, rule.calls, calls[method]))
		}
		if calls[method] == rule.calls && len(raw) == 1 &&
			(rule.wire != iamv1.InternalIAMService_Check_FullMethodName || narrowed[rule.wire]) {
			approved = append(approved, boundaryRPCRead{RPC: rule.wire, boundaryReader: raw[0]})
		}
	}
	slices.Sort(findings)
	return approved, findings
}

func boundaryAuthoritySelection(info *types.Info, expr ast.Expr) *types.Selection {
	if selector, ok := expr.(*ast.SelectorExpr); ok {
		return info.Selections[selector]
	}
	return nil
}

func boundaryAuthorityInterfaceMethod(selection *types.Selection, name string, receiver types.Type) bool {
	if selection == nil || selection.Obj().Name() != name {
		return false
	}
	iface, ok := selection.Recv().Underlying().(*types.Interface)
	return ok && types.Implements(receiver, iface)
}

func boundaryAuthorityOwnMethod(sp *surfaceSrcPkg, selection *types.Selection, expr ast.Expr, owner *types.Func) bool {
	if selection == nil || selection.Kind() != types.MethodVal || len(selection.Index()) != 1 {
		return false
	}
	receiver, ok := ast.Unparen(expr.(*ast.SelectorExpr).X).(*ast.Ident)
	return ok && sp.info.Uses[receiver] == owner.Signature().Recv()
}
