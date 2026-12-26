// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocationpolicy_test

import (
	"go/ast"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func isSigningSnapshotMethod(pf *pkgFiles, fn *ast.FuncDecl) bool {
	return path.Dir(pf.fset.Position(fn.Pos()).Filename) == "internal/tokensigner" &&
		fn.Recv != nil && recvType(fn.Recv.List[0].Type) == "Signer"
}

// judgeSigningSnapshot follows the TakenAt field of every snapshot that can
// reach the caller, including the second read after waiting out the cutoff.
func judgeSigningSnapshot(pf *pkgFiles, fn *ast.FuncDecl, e ast.Expr, depth int) (string, string) {
	r := rootOf(e)
	if depth < 12 {
		switch x := r.(type) {
		case *ast.Ident:
			return judgeSnapshotAssignments(pf, fn, x.Name, depth+1)
		case *ast.CompositeLit:
			if isIdent(x.Type, "SigningSnapshot") {
				for _, elt := range x.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok && isIdent(kv.Key, "TakenAt") {
						return judge(pf, fn, kv.Value, depth)
					}
				}
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				break
			}
			if fn.Name.Name == "NewFromKeySnapshot" && isIdent(sel.X, "keys") && sel.Sel.Name == "ActiveSigningSnapshot" && len(x.Args) == 1 {
				// KeySnapshotProvider supplies key and issue time in one read.
				// Service wiring passes Keystore backed by SigningKeyRepo.
				return "shared", "порт снимка ключа и момента"
			}
			if fn.Recv != nil && len(fn.Recv.List[0].Names) == 1 && isIdent(sel.X, fn.Recv.List[0].Names[0].Name) {
				if sel.Sel.Name == "read" {
					return judgeSnapshotReaders(pf, depth+1)
				}
				if callee := declOf(pf, sel.Sel.Name); callee != nil {
					if _, ok := sameReceiver(callee, fn); ok {
						return judgeSnapshotReturns(pf, callee, depth+1)
					}
				}
			}
		}
	}
	return "finding", "непрослеживаемый источник поля TakenAt: " + exprString(pf, r)
}

// judgeSnapshotAssignments checks all definitions of the snapshot and all
// direct writes to TakenAt. A later write can invalidate a lawful initial value.
func judgeSnapshotAssignments(pf *pkgFiles, fn *ast.FuncDecl, name string, depth int) (string, string) {
	proof := snapshotProof{why: "снимок без определения: " + name}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if addr, ok := n.(*ast.UnaryExpr); ok && addr.Op == token.AND &&
			(isIdent(addr.X, name) || isSnapshotMoment(addr.X, name)) {
			proof.add("finding", "адрес снимка или его момента передаётся по ссылке: "+exprString(pf, addr))
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			var rhs ast.Expr
			switch {
			case len(as.Lhs) == len(as.Rhs):
				rhs = as.Rhs[i]
			case i == 0 && len(as.Rhs) == 1:
				rhs = as.Rhs[0]
			}
			switch {
			case isIdent(lhs, name):
				if rhs == nil {
					proof.add("finding", "присваивание снимка без прослеживаемого результата: "+exprString(pf, lhs))
				} else {
					proof.add(judgeSigningSnapshot(pf, fn, rhs, depth))
				}
			case isSnapshotMoment(lhs, name):
				if !normalizesSnapshotMoment(rhs, name) {
					proof.add("finding", "момент снимка подменён после чтения: "+exprString(pf, lhs))
				}
			}
		}
		return true
	})
	return proof.result()
}

func isSnapshotMoment(e ast.Expr, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && isIdent(sel.X, name) && sel.Sel.Name == "TakenAt"
}

func normalizesSnapshotMoment(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "UTC" && isSnapshotMoment(sel.X, name)
}

func judgeSnapshotReturns(pf *pkgFiles, fn *ast.FuncDecl, depth int) (string, string) {
	proof := snapshotProof{why: "читатель без возврата снимка: " + fn.Name.Name}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return true
		}
		if lit, ok := ret.Results[0].(*ast.CompositeLit); ok && isIdent(lit.Type, "SigningSnapshot") && len(lit.Elts) == 0 &&
			len(ret.Results) == 2 && !isIdent(ret.Results[1], "nil") {
			return true // the failed read has no issue moment
		}
		proof.add(judgeSigningSnapshot(pf, fn, ret.Results[0], depth))
		return true
	})
	return proof.result()
}

// Signer's reader is initialized in constructors. Check every initialization
// and fail if it is subsequently assigned outside the proven closures.
func judgeSnapshotReaders(pf *pkgFiles, depth int) (string, string) {
	proof := snapshotProof{why: "подписант без читателя снимка"}
	for _, file := range pf.files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if !isIdent(x.Type, "Signer") {
						break
					}
					for _, elt := range x.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok && isIdent(kv.Key, "read") {
							if reader, ok := kv.Value.(*ast.FuncLit); ok {
								proof.add(judgeSnapshotReturns(pf, &ast.FuncDecl{Name: fn.Name, Type: reader.Type, Body: reader.Body}, depth))
							} else {
								proof.add("finding", "непрослеживаемый читатель снимка: "+exprString(pf, kv.Value))
							}
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "read" {
							proof.add("finding", "перезапись читателя снимка: "+exprString(pf, lhs))
						}
					}
				}
				return true
			})
		}
	}
	return proof.result()
}

type snapshotProof struct {
	verdict string
	why     string
}

func (p *snapshotProof) add(verdict, why string) {
	if p.verdict == "" || p.verdict != "finding" && verdict == "finding" {
		p.verdict, p.why = verdict, why
	}
}

func (p snapshotProof) result() (string, string) {
	if p.verdict == "" {
		return "finding", p.why
	}
	return p.verdict, p.why
}

func TestSigningSnapshotCensusInjection(t *testing.T) {
	const file = "internal/tokensigner/signer.go"
	signer := string(mustRead(t, filepath.Join(moduleRoot(t), file)))
	for _, c := range []struct {
		name, old, replacement string
	}{
		{name: "снимок ключа из локального времени", old: "TakenAt: at", replacement: "TakenAt: time.Now()"},
		{name: "локальная перезапись после чтения", old: "snapshot.TakenAt = snapshot.TakenAt.UTC()", replacement: "snapshot.TakenAt = time.Now().UTC()"},
		{name: "локальная перезапись только после ожидания", old: "snapshot, err = s.readSnapshot(ctx)", replacement: "snapshot, err = s.readSnapshot(ctx)\n\tsnapshot.TakenAt = time.Now()"},
		{name: "локальная поправка к общему моменту", old: "snapshot.TakenAt = snapshot.TakenAt.UTC()", replacement: "snapshot.TakenAt = snapshot.TakenAt.Add(time.Since(snapshot.TakenAt))"},
		{name: "локальная перезапись через указатель", old: "snapshot.TakenAt = snapshot.TakenAt.UTC()", replacement: "at := &snapshot.TakenAt\n\t*at = time.Now().UTC()"},
		{name: "исходный снимок"},
	} {
		t.Run(c.name, func(t *testing.T) {
			source := signer
			if c.old != "" {
				require.Equal(t, 1, strings.Count(source, c.old), "точка мутации в настоящем подписанте")
				source = strings.Replace(source, c.old, c.replacement, 1)
			}
			root := t.TempDir()
			target := filepath.Join(root, file)
			require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o750))
			require.NoError(t, os.WriteFile(target, []byte(source), 0o600))
			res := scanTree(t, root, []string{"internal"})
			require.Len(t, res.sinks, 1)
			iat := res.sinks[0]
			require.Equal(t, "iat", iat.form)
			require.Contains(t, iat.pos, file+":")
			if c.old == "" {
				require.Equal(t, "shared", iat.verdict, iat.why)
			} else {
				require.Equal(t, "finding", iat.verdict, iat.why)
			}
		})
	}
}
