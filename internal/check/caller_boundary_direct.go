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

type boundaryDirectRoute struct {
	wire, listener, producer string
}

// Обработчики выдачи различают пользователей и сервисные аккаунты
// при проверке автора запроса. Запись разрешает один синхронный вызов.
var callerBoundaryDirectRoutes = []boundaryDirectRoute{
	{iamv1.SAKeyService_Issue_FullMethodName, "public", "operations.PrincipalFromContext"},
	{iamv1.UserTokenService_Issue_FullMethodName, "public", "operations.PrincipalFromContext"},
}

type boundaryDirectReference struct {
	producer string
	position token.Position
	call     bool
}

// checkCallerBoundaryDirectReads проверяет тело каждого зарегистрированного
// обработчика, включая ссылки внутри вложенных функций.
func checkCallerBoundaryDirectReads(p *surfaceProgram, registered []boundaryRPC) (int, []string) {
	rosterPackage := p.byPath[callerBoundaryRosterPkg]
	if rosterPackage == nil {
		return 0, []string{"граница вызывающего: отсутствует пакет moduleidentity"}
	}
	roster, ok := rosterPackage.types.Scope().Lookup("Roster").(*types.TypeName)
	if !ok {
		return 0, []string{"граница вызывающего: отсутствует тип moduleidentity.Roster"}
	}

	declared := make(map[boundaryDirectRoute]bool, len(callerBoundaryDirectRoutes))
	for _, route := range callerBoundaryDirectRoutes {
		declared[route] = false
	}

	var findings []string
	count := 0
	byMethod := make(map[*types.Func][]boundaryDirectReference)
	for _, rpc := range registered {
		method := rpc.Method.Origin()
		references, checked := byMethod[method]
		if !checked {
			body := boundaryFunction(p, method)
			if body.decl == nil {
				findings = append(findings, fmt.Sprintf("%s %s [%s]: исходное тело %s недоступно", rpc.Position, rpc.Wire, rpc.Listener, method.FullName()))
				continue
			}
			references = boundaryDirectReferences(p.fset, body, roster.Type())
			byMethod[method] = references
			count += len(references)
		}
		for _, reference := range references {
			key := boundaryDirectRoute{rpc.Wire, rpc.Listener, reference.producer}
			used, allowed := declared[key]
			if !allowed {
				findings = append(findings, fmt.Sprintf("%s %s [%s]: нет декларации чтения %s", reference.position, rpc.Wire, rpc.Listener, reference.producer))
				continue
			}
			declared[key] = true
			switch {
			case !reference.call:
				findings = append(findings, fmt.Sprintf("%s %s [%s]: декларация %s требует прямого синхронного вызова", reference.position, rpc.Wire, rpc.Listener, reference.producer))
			case used:
				findings = append(findings, fmt.Sprintf("%s %s [%s]: лишний прямой вызов %s", reference.position, rpc.Wire, rpc.Listener, reference.producer))
			}
		}
	}
	for route, used := range declared {
		if !used {
			findings = append(findings, fmt.Sprintf("%s [%s]: у декларации %s отсутствует прямой вызов", route.wire, route.listener, route.producer))
		}
	}
	slices.Sort(findings)
	return count, findings
}

func boundaryDirectReferences(fset *token.FileSet, rpc boundaryRPCBody, roster types.Type) []boundaryDirectReference {
	body := rpc.decl.Body
	var references []boundaryDirectReference
	ast.PreorderStack(body, nil, func(node ast.Node, stack []ast.Node) bool {
		ident, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		fn, expr, parents := callerBoundaryReference(rpc.info, ident, stack)
		if producer := callerIdentityProducer(rpc.info, expr, fn, roster); producer != "" {
			references = append(references, boundaryDirectReference{
				producer: producer,
				position: fset.PositionFor(ident.Pos(), false),
				call:     callerBoundaryDirectCall(expr, parents, body),
			})
		}
		return true
	})
	return references
}
