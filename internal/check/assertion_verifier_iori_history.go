// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"go/ast"
	"go/token"
	"strconv"
)

// Точный префикс подписанных байтов (INSTALL.md, допуск истории PostgreSQL).
// Кавычка в байте 32 (с нуля) равна 0x22. В authData на той же позиции любой
// принимаемый WebAuthn требует UP (0x01), поэтому множества сообщений разделены.
const ioriHistoryProofPrefix = "kaname.iori-history.confirm.v1\x00{\""

// ioriHistoryProofImports отклоняет имена, которые могли быть переобъявлены.
// Объект Go AST может отсутствовать даже у затеняющего имени. Поэтому имя
// импорта допустимо только в объявлении самого импорта и слева от точки.
func ioriHistoryProofImports(file *ast.File, imports map[string]string) map[string]string {
	proven := map[string]string{}
	for name, path := range imports {
		if path == "bytes" || path == "crypto/ed25519" {
			proven[name] = path
		}
	}
	if len(proven) != 2 {
		return nil
	}
	qualifiers := map[*ast.Ident]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.ImportSpec:
			qualifiers[node.Name] = true
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok {
				qualifiers[id] = true
			}
		case *ast.Ident:
			if !qualifiers[node] {
				delete(proven, node.Name)
			}
		}
		return true
	})
	return proven
}

// ioriHistoryProofSignature доказывает защиту именно этого вызова. Последний
// && запускает Verify только после HasPrefix того же среза. Простые аргументы
// Verify не выполняют код между проверкой префикса и проверкой подписи.
func ioriHistoryProofSignature(ret *ast.ReturnStmt, imports map[string]string) *ast.SelectorExpr {
	if len(ret.Results) != 2 {
		return nil
	}
	condition, ok := ast.Unparen(ret.Results[1]).(*ast.BinaryExpr)
	if !ok || condition.Op != token.LAND {
		return nil
	}
	verify, selector := signatureProtocolCall(condition.Y, imports, "crypto/ed25519", "Verify")
	if verify == nil || len(verify.Args) != 3 {
		return nil
	}
	_, keyOK := verify.Args[0].(*ast.Ident)
	message, messageOK := verify.Args[1].(*ast.Ident)
	_, signatureOK := verify.Args[2].(*ast.Ident)
	if !keyOK || !messageOK || !signatureOK || message.Obj == nil {
		return nil
	}
	if _, local := message.Obj.Decl.(*ast.AssignStmt); !local {
		return nil
	}
	guard := ast.Unparen(condition.X)
	if previous, ok := guard.(*ast.BinaryExpr); ok && previous.Op == token.LAND {
		guard = previous.Y
	}
	prefix, _ := signatureProtocolCall(guard, imports, "bytes", "HasPrefix")
	if prefix == nil || len(prefix.Args) != 2 {
		return nil
	}
	checked, ok := ast.Unparen(prefix.Args[0]).(*ast.Ident)
	if !ok || checked.Obj != message.Obj || !isIoriHistoryProofPrefix(prefix.Args[1]) {
		return nil
	}
	return selector
}

func signatureProtocolCall(expr ast.Expr, imports map[string]string, path, name string) (*ast.CallExpr, *ast.SelectorExpr) {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return nil, nil
	}
	selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != name {
		return nil, nil
	}
	qualifier, ok := selector.X.(*ast.Ident)
	if !ok || qualifier.Obj != nil || imports[qualifier.Name] != path {
		return nil, nil
	}
	return call, selector
}

// isIoriHistoryProofPrefix читает []byte(домен + литерал), разрешая домен
// в его строковую константу.
func isIoriHistoryProofPrefix(expr ast.Expr) bool {
	conversion, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || conversion.Ellipsis.IsValid() || len(conversion.Args) != 1 {
		return false
	}
	slice, ok := conversion.Fun.(*ast.ArrayType)
	if !ok || slice.Len != nil {
		return false
	}
	element, ok := slice.Elt.(*ast.Ident)
	if !ok || element.Name != "byte" || element.Obj != nil {
		return false
	}
	joined, ok := ast.Unparen(conversion.Args[0]).(*ast.BinaryExpr)
	if !ok || joined.Op != token.ADD {
		return false
	}
	domain, ok := ast.Unparen(joined.X).(*ast.Ident)
	if !ok || domain.Obj == nil || domain.Obj.Kind != ast.Con {
		return false
	}
	decl, ok := domain.Obj.Decl.(*ast.ValueSpec)
	if !ok || len(decl.Names) != 1 || len(decl.Values) != 1 {
		return false
	}
	first, firstOK := ast.Unparen(decl.Values[0]).(*ast.BasicLit)
	last, lastOK := ast.Unparen(joined.Y).(*ast.BasicLit)
	if !firstOK || !lastOK || first.Kind != token.STRING || last.Kind != token.STRING {
		return false
	}
	domainBytes, domainErr := strconv.Unquote(first.Value)
	jsonBytes, jsonErr := strconv.Unquote(last.Value)
	return domainErr == nil && jsonErr == nil && domainBytes+jsonBytes == ioriHistoryProofPrefix
}
