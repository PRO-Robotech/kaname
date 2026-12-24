// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package auditlistfilter

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The gate stops at package boundaries. Follow shared.ScopedOperationPage
// across both of them. The integration tests in pg exercise these predicates
// against the database, including revocation between pages.
func TestSharedListOperations_NarrowsByCaller(t *testing.T) {
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the Kaname checkout")
	}
	root := filepath.Join(filepath.Dir(self), "..", "..", "internal")
	read := func(path string) string {
		t.Helper()
		src, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		return string(src)
	}
	shared := read("apps/kaname/shared/list_operations.go")
	repo := read("repo/kaname/pg/operation_history_page.go")
	owner := read("repo/kaname/pg/operation_owner.go")
	if missing := missingScope(t, owner, shared, repo); missing != "" {
		t.Fatalf("unproven ListOperations scope: %s", missing)
	}
	if missingScope(t, strings.ReplaceAll(owner, "kaname.active_account_ids", "other"), shared, repo) == "" {
		t.Error("accepted cluster history without active account scope")
	}
	for _, remove := range []string{
		"operations.ListForCaller", "&& !allAuthors", "r.ResourceOperationsPage",
		"authzguard.ResolveOperationLogin", "authzguard.AllowsVerb", "reader.beginPage",
		"r.operationReader", "authority.OperationListRelations(reader)", "r.tx.Query",
		"r.tx.QueryRow", "kaname.operation_history_visibility", "pageVisibility",
		"p.login.Principal.ID", "kaname.operation_history_allowed", "a.principal_id=@person",
		"a.target_generation=nullif(@generation,'')::uuid", "kaname.active_account_ids",
	} {
		a, b := strings.ReplaceAll(shared, remove, "other"), strings.ReplaceAll(repo, remove, "other")
		if remove == "&& !allAuthors" {
			a = strings.ReplaceAll(shared, remove, "")
		}
		if missingScope(t, owner, a, b) == "" {
			t.Errorf("accepted missing %q", remove)
		}
	}
	if missingScope(t, owner, shared, strings.Replace(repo, "WHERE p.valid", "LIMIT @limit WHERE p.valid", 1)) == "" {
		t.Error("accepted pagination before caller filtering")
	}
}

// Inspect executable declarations without comments. A call in a different
// function or an unused query cannot vouch for the page we actually serve.
func missingScope(t *testing.T, owner, shared, repo string) string {
	t.Helper()
	bodies := map[string]string{}
	literals := map[string]string{}
	for _, source := range []string{owner, shared, repo} {
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, "", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				var body bytes.Buffer
				if err := format.Node(&body, fs, d.Body); err != nil {
					t.Fatal(err)
				}
				bodies[d.Name.Name] = strings.Join(strings.Fields(body.String()), " ")
			case *ast.GenDecl:
				if d.Tok != token.CONST {
					continue
				}
				for _, spec := range d.Specs {
					v := spec.(*ast.ValueSpec)
					if len(v.Names) != 1 || len(v.Values) != 1 {
						continue
					}
					name := v.Names[0].Name
					if name != "operationAccountVisible" && name != "operationPageSQL" {
						continue
					}
					value, ok := operationLiteral(v.Values[0], literals)
					if !ok {
						return "unresolved " + name
					}
					literals[name] = value
				}
			}
		}
	}
	before, _, ok := strings.Cut(strings.Join(strings.Fields(literals["operationPageSQL"]), " "), " LIMIT ")
	if !ok {
		return "operationPageSQL LIMIT"
	}
	bodies["operationPageSQL"] = before
	for name, checks := range map[string][]string{
		"ScopedOperationPage": {
			`if !ok && u.objectType == "" && !allAuthors { return u.ownPage(ctx,`,
			"return r.ResourceOperationsPage(ctx, u.checker, domain.ResourceRef{Type: u.objectType, ID: resourceID}, allAuthors,",
		},
		"ownPage": {"operations.ListForCaller(ctx, u.opsRepo,"},
		"ResourceOperationsPage": {
			"mode := ownOperations if allAuthors { mode = historyOperations }",
			"reader, err := r.operationReader(ctx)",
			"reader.beginPage(ctx, target, mode)",
			"checker := authority.OperationListRelations(reader)",
			`authzguard.AllowsVerb(ctx, checker, "v_list", operationObjects[target.Type], target.ID)`,
			`if !allowed { return nil, "", authzguard.PermissionDenied() }`,
			"return reader.readOperationPage(ctx, p, size, token)",
		},
		"beginPage": {
			"authzguard.ResolveOperationLogin(ctx, r)",
			"r.tx.QueryRow(ctx,",
			"kaname.operation_history_visibility",
			"pageVisibility(ctx, r.tx, accountPageVisibilitySQL",
			"operationPage{login: login, target: target, mode: mode}",
			"if !login.Scope.Allows(domain.AccountID(page.account))",
		},
		"readOperationPage": {
			"r.tx.Query(ctx, operationPageSQL, pgx.NamedArgs{",
			`"kind": p.login.Principal.Type, "person": p.login.Principal.ID`,
			`"mode": p.mode, "type": p.target.Type, "target": p.target.ID, "generation": p.generation`,
		},
		"operationPageSQL": {
			"(@mode<>'history' OR (@kind='user' AND kaname.operation_history_allowed(@type,@target,@person)))",
			"WHERE p.valid AND (",
			"(@account='' OR EXISTS (SELECT FROM kaname.active_account_ids enabled WHERE enabled.account_id=@account))",
			"(@mode<>'cluster' OR (",
			"EXISTS (SELECT FROM kaname.active_account_ids active WHERE active.account_id=a.account_id)",
			"kaname.operation_instance_matches('iam.account',a.account_id,a.account_generation)",
			"(@mode='history' OR (@mode='own' AND a.principal_type=@kind AND a.principal_id=@person))",
			"AND a.target_type=@type AND a.target_id=@target AND a.target_generation=nullif(@generation,'')::uuid",
		},
	} {
		for _, check := range checks {
			if !strings.Contains(bodies[name], check) {
				return name + " needs " + check
			}
		}
	}
	return ""
}

// Resolve only literal SQL and previously inspected constants. Reject
// dynamic fragments rather than guessing which predicates they contain.
func operationLiteral(e ast.Expr, known map[string]string) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(x.Value)
		return text, x.Kind == token.STRING && err == nil
	case *ast.BinaryExpr:
		a, aok := operationLiteral(x.X, known)
		b, bok := operationLiteral(x.Y, known)
		return a + b, x.Op == token.ADD && aok && bok
	case *ast.Ident:
		text, ok := known[x.Name]
		return text, ok
	}
	return "", false
}
