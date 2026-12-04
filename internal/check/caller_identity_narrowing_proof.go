// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
)

const (
	checkNarrowingAPI    = "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	checkNarrowingRPC    = checkNarrowingAPI + "/InternalIAMService/Check"
	checkHandlerPackage  = "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	checkModuleReader    = "github.com/PRO-Robotech/kaname/internal/moduleidentity.Roster.FromContext"
	callerNarrowingGuard = "github.com/PRO-Robotech/kaname/internal/authzguard"
)

func callerCheckWireMethod(p *surfaceProgram) string {
	api := p.byPath[checkNarrowingAPI]
	if api == nil || api.types == nil {
		return ""
	}
	method, ok := api.types.Scope().Lookup("InternalIAMService_Check_FullMethodName").(*types.Const)
	if !ok || method.Val().Kind() != constant.String {
		return ""
	}
	return constant.StringVal(method.Val())
}

type callerCheckReadProof struct {
	read      CallerIdentityRead
	helper    callerBody
	narrowing *ast.CallExpr
}

// callerProveCheckRead follows the module identity read into the concrete
// Check narrowing helper. This is the one read witnessed by the internal
// HTTPS Check probe. Other reads, including those in the same body, still
// require their own declarations.
func callerProveCheckRead(p *surfaceProgram, handler *types.Func, body callerBody, lookup func(*types.Func) callerBody) callerCheckReadProof {
	var proof callerCheckReadProof
	if handler == nil || handler.Pkg() == nil || handler.Pkg().Path() != checkHandlerPackage || handler.Name() != "Check" {
		return proof
	}
	block, ok := body.node.(*ast.BlockStmt)
	if !ok || block == nil {
		return proof
	}
	receiver := handler.Type().(*types.Signature).Recv()
	if receiver == nil || !isNamed(receiver.Type(), checkHandlerPackage, "Handler") {
		return proof
	}
	object, selection, _ := types.LookupFieldOrMethod(receiver.Type(), true, handler.Pkg(), "requireCheckInCallerDomain")
	helper, ok := object.(*types.Func)
	if !ok || len(selection) != 1 {
		return proof
	}
	helperBody := lookup(helper.Origin())
	narrowing := callerCheckProfileGuard(p, helper, helperBody)
	if narrowing == nil {
		return proof
	}
	for _, statement := range block.List {
		guard, ok := statement.(*ast.IfStmt)
		if !ok || len(guard.Body.List) != 1 {
			continue
		}
		init, ok := guard.Init.(*ast.AssignStmt)
		if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 2 || len(init.Rhs) != 1 {
			continue
		}
		read, ok := ast.Unparen(init.Rhs[0]).(*ast.CallExpr)
		if !ok || callerProducer(callerFunction(body.sp, read.Fun)) != checkModuleReader {
			continue
		}
		module, recognized := callerVariable(body.sp, init.Lhs[0]), callerVariable(body.sp, init.Lhs[1])
		if module == nil || recognized == nil || callerVariable(body.sp, guard.Cond) != recognized {
			continue
		}
		use, ok := guard.Body.List[0].(*ast.IfStmt)
		if !ok || !callerCheckReturnsHelperError(body.sp, use, helper, receiver, module) {
			continue
		}
		if proof.narrowing != nil {
			return callerCheckReadProof{}
		}
		proof = callerCheckReadProof{callerReadAt(p, body, read, checkModuleReader, checkNarrowingRPC), helperBody, narrowing}
	}
	return proof
}

func callerCheckReturnsHelperError(sp *surfaceSrcPkg, guard *ast.IfStmt, helper *types.Func, receiver, module *types.Var) bool {
	init, ok := guard.Init.(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 || len(guard.Body.List) != 1 {
		return false
	}
	call, ok := ast.Unparen(init.Rhs[0]).(*ast.CallExpr)
	if !ok || len(call.Args) != 2 || callerFunction(sp, call.Fun) != helper || callerVariable(sp, call.Args[0]) != module {
		return false
	}
	selection, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || callerVariable(sp, selection.X) != receiver {
		return false
	}
	err := callerVariable(sp, init.Lhs[0])
	cond, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if err == nil || !ok || cond.Op != token.NEQ || callerVariable(sp, cond.X) != err || !callerNil(sp, cond.Y) {
		return false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) == 2 && callerNil(sp, ret.Results[0]) && callerVariable(sp, ret.Results[1]) == err
}

func callerCheckProfileGuard(p *surfaceProgram, helper *types.Func, body callerBody) *ast.CallExpr {
	wire := callerCheckWireMethod(p)
	block, ok := body.node.(*ast.BlockStmt)
	if wire == "" || !ok || block == nil || len(block.List) == 0 {
		return nil
	}
	params := helper.Type().(*types.Signature).Params()
	guard, ok := block.List[0].(*ast.IfStmt)
	if params.Len() != 2 || !ok || guard.Init != nil || len(guard.Body.List) != 1 {
		return nil
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || !callerNil(body.sp, ret.Results[0]) {
		return nil
	}
	negation, ok := ast.Unparen(guard.Cond).(*ast.UnaryExpr)
	if !ok || negation.Op != token.NOT {
		return nil
	}
	call, ok := ast.Unparen(negation.X).(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return nil
	}
	fn := callerFunction(body.sp, call.Fun)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != callerNarrowingGuard || fn.Name() != "NarrowsCallerArgument" {
		return nil
	}
	name := body.sp.info.Types[call.Args[0]].Value
	if name == nil || name.Kind() != constant.String || constant.StringVal(name) != wire {
		return nil
	}
	profile, ok := ast.Unparen(call.Args[1]).(*ast.SelectorExpr)
	if !ok || profile.Sel.Name != "Profile" || callerVariable(body.sp, profile.X) != params.At(0) {
		return nil
	}
	return call
}
