// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"go/ast"
	"go/token"
	"go/types"
)

// Замыкание в defer читает локальную ячейку при выходе, в том числе при panic.
// Источник можно уточнить только для этого чтения: присваивание предшествует
// регистрации defer, а в оставшейся жизни ячейки нет замен и других захватов.
func (g *callerGraph) indexCallerDeferredCaptures(owners map[*ast.FuncLit]fkey) {
	for node, body := range g.bodies {
		outer, ok := body.node.(*ast.BlockStmt)
		if !ok || node.fn == nil || len(outer.List) > callerLifetimeStepLimit ||
			node.fn.Signature().TypeParams().Len() != 0 || node.fn.Signature().RecvTypeParams().Len() != 0 {
			continue
		}
		for i := 1; i < len(outer.List); i++ {
			guard, ok := outer.List[i].(*ast.IfStmt)
			if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 4 {
				continue
			}
			deferStmt, ok := guard.Body.List[3].(*ast.DeferStmt)
			if !ok || len(deferStmt.Call.Args) != 0 {
				continue
			}
			lit, ok := ast.Unparen(deferStmt.Call.Fun).(*ast.FuncLit)
			if !ok || owners[lit] != callerKey(node) {
				continue
			}
			read, source, ok := g.deferredCaptureSource(body.sp, callerKey(node), outer, outer.List[i-1], guard, lit)
			if ok {
				if g.deferredCaptureSources == nil {
					g.deferredCaptureSources = make(map[valueSrc]valueSrc)
				}
				g.deferredCaptureSources[read] = source
			}
		}
	}
}

func (g *callerGraph) deferredCaptureSource(sp *surfaceSrcPkg, fk fkey, outer *ast.BlockStmt, previous ast.Stmt, guard *ast.IfStmt, lit *ast.FuncLit) (valueSrc, valueSrc, bool) {
	empty := valueSrc{}
	initial, ok := previous.(*ast.AssignStmt)
	if !ok || initial.Tok != token.DEFINE || len(initial.Lhs) != 1 || len(initial.Rhs) != 1 {
		return empty, empty, false
	}
	id, ok := initial.Lhs[0].(*ast.Ident)
	if !ok {
		return empty, empty, false
	}
	v, ok := sp.info.Defs[id].(*types.Var)
	if !ok || !deferredCaptureNilGuard(sp, guard.Cond, v, token.EQL) || g.index.addrTaken[v.Origin()] {
		return empty, empty, false
	}
	iface, ok := v.Type().Underlying().(*types.Interface)
	if !ok || iface.NumMethods() == 0 {
		return empty, empty, false
	}
	// Только прямое чтение поля в начальной ветви. Оно остаётся источником
	// всех обычных чтений этой переменной, включая чтения после guard.
	selector, ok := ast.Unparen(initial.Rhs[0]).(*ast.SelectorExpr)
	if !ok || sp.info.Selections[selector] == nil || sp.info.Selections[selector].Kind() != types.FieldVal {
		return empty, empty, false
	}
	assignment, ok := guard.Body.List[1].(*ast.AssignStmt)
	if !ok || assignment.Tok != token.ASSIGN || len(assignment.Lhs) != 2 || len(assignment.Rhs) != 1 ||
		!deferredCaptureUse(sp, assignment.Lhs[0], v) {
		return empty, empty, false
	}
	errVar := deferredCaptureErrorVar(sp, guard.Body.List[0])
	check, ok := guard.Body.List[2].(*ast.IfStmt)
	if errVar == nil || !deferredCaptureUse(sp, assignment.Lhs[1], errVar) || !ok || check.Init != nil || check.Else != nil ||
		len(check.Body.List) != 1 || !deferredCaptureNilGuard(sp, check.Cond, errVar, token.NEQ) {
		return empty, empty, false
	}
	if _, returns := check.Body.List[0].(*ast.ReturnStmt); !returns {
		return empty, empty, false
	}
	call, ok := ast.Unparen(assignment.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return empty, empty, false
	}
	results, ok := sp.info.TypeOf(call).(*types.Tuple)
	if !ok || results.Len() != 2 || !types.Identical(results.At(0).Type(), v.Type()) ||
		!types.Identical(results.At(1).Type(), errVar.Type()) {
		return empty, empty, false
	}
	initialSource := valueSrc{pkg: sp, fk: fk, expr: initial.Rhs[0], tuple: -1}
	source := valueSrc{pkg: sp, fk: fk, expr: call, tuple: 0}
	writes := g.index.varWrites[v]
	if len(writes) != 2 || writes[0] != initialSource || writes[1] != source {
		return empty, empty, false
	}
	read := deferredCaptureArgument(sp, lit, v)
	if read == nil || !deferredCaptureClosed(sp, outer, initial, assignment, read, v) {
		return empty, empty, false
	}
	return valueSrc{pkg: sp, fk: fkey{lit: lit}, expr: read, tuple: -1}, source, true
}

func deferredCaptureUse(sp *surfaceSrcPkg, expr ast.Expr, v *types.Var) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && sp.info.Uses[id] == v
}

func deferredCaptureNilGuard(sp *surfaceSrcPkg, expr ast.Expr, v *types.Var, op token.Token) bool {
	cond, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	return ok && cond.Op == op && deferredCaptureUse(sp, cond.X, v) && callerNil(sp, cond.Y)
}

func deferredCaptureErrorVar(sp *surfaceSrcPkg, stmt ast.Stmt) *types.Var {
	decl, ok := stmt.(*ast.DeclStmt)
	if !ok {
		return nil
	}
	vars, ok := decl.Decl.(*ast.GenDecl)
	if !ok || vars.Tok != token.VAR || len(vars.Specs) != 1 {
		return nil
	}
	spec, ok := vars.Specs[0].(*ast.ValueSpec)
	if !ok || len(spec.Names) != 1 || len(spec.Values) != 0 {
		return nil
	}
	v, _ := sp.info.Defs[spec.Names[0]].(*types.Var)
	if v == nil || !types.Identical(v.Type(), types.Universe.Lookup("error").Type()) {
		return nil
	}
	return v
}

func deferredCaptureArgument(sp *surfaceSrcPkg, lit *ast.FuncLit, v *types.Var) *ast.Ident {
	if lit.Type.Params.NumFields() != 0 || lit.Type.Results.NumFields() != 0 || len(lit.Body.List) != 1 {
		return nil
	}
	stmt, ok := lit.Body.List[0].(*ast.AssignStmt)
	if !ok || stmt.Tok != token.ASSIGN || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return nil
	}
	blank, ok := stmt.Lhs[0].(*ast.Ident)
	call, calls := ast.Unparen(stmt.Rhs[0]).(*ast.CallExpr)
	if !ok || blank.Name != "_" || !calls {
		return nil
	}
	callee, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return nil
	}
	fn, ok := sp.info.Uses[callee].(*types.Func)
	if !ok || fn.Signature().Variadic() || fn.Signature().TypeParams().Len() != 0 {
		return nil
	}
	var read *ast.Ident
	for _, arg := range call.Args {
		if deferredCaptureUse(sp, arg, v) {
			if read != nil {
				return nil
			}
			read, _ = ast.Unparen(arg).(*ast.Ident)
		}
	}
	return read
}

func deferredCaptureClosed(sp *surfaceSrcPkg, outer *ast.BlockStmt, initial, assignment *ast.AssignStmt, read *ast.Ident, v *types.Var) bool {
	// В типизированном Go копия интерфейса не открывает его локальную ячейку.
	// Не применяем это доказательство к телам, допускающим обход этой границы.
	for _, pkg := range sp.types.Imports() {
		if pkg.Path() == "unsafe" || pkg.Path() == "C" {
			return false
		}
	}
	steps, complete := 0, true
	ast.PreorderStack(outer, nil, func(n ast.Node, ancestors []ast.Node) bool {
		steps++
		if !complete || steps > callerLifetimeStepLimit {
			complete = false
			return false
		}
		switch node := n.(type) {
		case *ast.LabeledStmt:
			complete = false
		case *ast.AssignStmt:
			if node != initial && node != assignment {
				for _, lhs := range node.Lhs {
					if deferredCaptureUse(sp, lhs, v) {
						complete = false
						return false
					}
				}
			}
		case *ast.RangeStmt:
			if node.Tok == token.ASSIGN && (deferredCaptureUse(sp, node.Key, v) || deferredCaptureUse(sp, node.Value, v)) {
				complete = false
			}
		case *ast.Ident:
			if node != read && sp.info.Uses[node] == v {
				for _, parent := range ancestors {
					if _, captures := parent.(*ast.FuncLit); captures {
						complete = false
						return false
					}
				}
			}
		}
		return complete
	})
	return complete
}
