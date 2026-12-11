// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"go/ast"
	"go/types"
	"slices"
)

const (
	callerBoundaryModule    = "github.com/PRO-Robotech/kaname"
	callerBoundaryDir       = "internal/apps/kaname/api/internal_iam"
	callerBoundaryPkg       = callerBoundaryModule + "/" + callerBoundaryDir
	callerBoundaryHelper    = "readCallerModule"
	callerBoundaryRosterPkg = callerBoundaryModule + "/internal/moduleidentity"
	callerBoundaryRoster    = "moduleidentity.Roster.FromContext"
)

func callerBoundaryReceiver(fn *types.Func, receiver types.Type) bool {
	return fn != nil && fn.Signature().Recv() != nil && types.Identical(fn.Signature().Recv().Type(), receiver)
}

// callerBoundaryReference разрешает и квалифицированное имя функции, и
// селектор метода, включая взятый как значение. Для координаты остаётся ident.
func callerBoundaryReference(info *types.Info, ident *ast.Ident, stack []ast.Node) (*types.Func, ast.Expr, []ast.Node) {
	obj := info.Uses[ident]
	if len(stack) > 0 {
		last := len(stack) - 1
		if expr, ok := stack[last].(*ast.SelectorExpr); ok && expr.Sel == ident {
			if selection := info.Selections[expr]; selection != nil {
				obj = selection.Obj()
			}
			fn, _ := obj.(*types.Func)
			return fn, expr, stack[:last]
		}
	}
	fn, _ := obj.(*types.Func)
	return fn, ident, stack
}

// callerBoundaryDirectCall отличает вызов в теле метода от захвата метода
// как значения, вызова внутри вложенной функции и отложенного вызова.
func callerBoundaryDirectCall(expr ast.Expr, parents []ast.Node, body *ast.BlockStmt) bool {
	for i, parent := range slices.Backward(parents) {
		if _, parens := parent.(*ast.ParenExpr); parens {
			continue
		}
		call, ok := parent.(*ast.CallExpr)
		if !ok || ast.Unparen(call.Fun) != expr {
			return false
		}
		for _, enclosing := range slices.Backward(parents[:i]) {
			switch stmt := enclosing.(type) {
			case *ast.FuncLit:
				return false
			case *ast.GoStmt:
				if stmt.Call == call {
					return false
				}
			case *ast.DeferStmt:
				if stmt.Call == call {
					return false
				}
			case *ast.BlockStmt:
				if enclosing == body {
					return true
				}
			}
		}
		return false
	}
	return false
}

func callerBoundaryRawRead(info *types.Info, expr ast.Expr, fn *types.Func, roster types.Type) string {
	producer := callerIdentityProducer(info, expr, fn, roster)
	switch producer {
	case callerBoundaryRoster, callerBoundaryRoster + " через интерфейс",
		"grpcsrv.CertIdentityFromContext", "grpcsrv.CertIdentityDomainFromContext":
		return producer
	default:
		return ""
	}
}

// callerIdentityProducer распознаёт функцию чтения по её типу,
// включая методы и функции, взятые как значения.
func callerIdentityProducer(info *types.Info, expr ast.Expr, fn *types.Func, roster types.Type) string {
	if fn == nil || fn.Pkg() == nil {
		return ""
	}
	name := fn.Name()
	recv := fn.Signature().Recv()
	if recv != nil && (name == "FromContext" || name == "FromTLSState") {
		pointer := types.NewPointer(roster)
		if types.Identical(recv.Type(), roster) || types.Identical(recv.Type(), pointer) {
			return "moduleidentity.Roster." + name
		}
		selection := boundaryAuthoritySelection(info, expr)
		if boundaryAuthorityInterfaceMethod(selection, name, roster) || boundaryAuthorityInterfaceMethod(selection, name, pointer) {
			return "moduleidentity.Roster." + name + " через интерфейс"
		}
	}
	if recv != nil {
		return ""
	}
	switch fn.Pkg().Path() {
	case "github.com/PRO-Robotech/corelib/operations":
		if name == "PrincipalFromContext" || name == "PrincipalFromContextOK" {
			return "operations." + name
		}
	case boundaryGRPCServer:
		switch name {
		case "CertIdentityFromContext", "CertIdentityDomainFromContext", "TrustedPrincipalFromContext", "TrustedSessionRecordFromContext":
			return "grpcsrv." + name
		}
	case boundaryGRPC + "/peer":
		if name == "FromContext" {
			return "peer.FromContext"
		}
	}
	return ""
}
