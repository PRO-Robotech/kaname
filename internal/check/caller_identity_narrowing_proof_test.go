// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"
)

const callerProofWire = "/kaname.cloud.iam.v1.InternalIAMService/Check"

func TestCallerRuntimeNarrowingRequiresExactWireIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, row       string
		generated, want bool
	}{
		{name: "exact", row: callerProofWire, generated: true, want: true},
		{name: "other_proto_namespace", row: "/other.cloud.iam.v1.InternalIAMService/Check", generated: true},
		{name: "missing_generated_source", row: callerProofWire},
		{name: "empty_table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, add := newCallerProofFixture(t)
			if tc.generated {
				add(checkNarrowingAPI, `package iamv1; const InternalIAMService_Check_FullMethodName = "`+callerProofWire+`"`)
			}
			row := ""
			if tc.row != "" {
				row = `"` + tc.row + `": {"data-plane"}`
			}
			add(callerNarrowingGuard, `package authzguard; var callerNarrowedArguments = map[string][]string{`+row+`}`)
			narrow, err := callerRuntimeNarrowing(p)
			if got := narrow[checkNarrowingRPC]; got != tc.want || (err != nil) != (tc.row != "" && !tc.want) {
				t.Fatalf("mapping = %v, error = %v", narrow, err)
			}
		})
	}
}

func TestCallerIdentityNarrowingProofCoversOneReadCoordinate(t *testing.T) {
	p, add := newCallerProofFixture(t)
	add(checkNarrowingAPI, `package iamv1; const InternalIAMService_Check_FullMethodName = "`+callerProofWire+`"`)
	add(checkNarrowingProfilePackage, `package moduleidentity
type Profile string
type Identity struct {Profile Profile}
type Roster struct{}
func (Roster) FromContext(any) (Identity, bool) {panic("parser fixture")}`)
	add(callerNarrowingGuard, `package authzguard
import "github.com/PRO-Robotech/kaname/internal/moduleidentity"
func NarrowsCallerArgument(string, moduleidentity.Profile) bool {panic("parser fixture")}`)
	sp := add(checkHandlerPackage, `package internal_iam
import (
  "github.com/PRO-Robotech/kaname/internal/authzguard"
  "github.com/PRO-Robotech/kaname/internal/moduleidentity"
  iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)
type Handler struct {module moduleidentity.Roster}
func (h *Handler) Check(ctx any, object string) (any, error) {
  _, _ = h.module.FromContext(ctx)
  if id, recognized := h.module.FromContext(ctx); recognized {
    if err := h.requireCheckInCallerDomain(id, object); err != nil {return nil, err}
  }
  return nil, nil
}
func (h *Handler) requireCheckInCallerDomain(id moduleidentity.Identity, object string) error {
  if !authzguard.NarrowsCallerArgument(iamv1.InternalIAMService_Check_FullMethodName, id.Profile) {return nil}
  panic("parser fixture")
}`)
	bodies := map[*types.Func]callerBody{}
	var handler *types.Func
	for _, raw := range sp.files[0].Decls {
		if fn, ok := raw.(*ast.FuncDecl); ok {
			obj := sp.info.Defs[fn.Name].(*types.Func)
			bodies[obj] = callerBody{sp, fn.Body, obj.FullName()}
			if obj.Name() == "Check" {
				handler = obj
			}
		}
	}
	proof := callerProveCheckRead(p, handler, bodies[handler], func(fn *types.Func) callerBody { return bodies[fn] })
	if proof.narrowing == nil {
		t.Fatal("expected the typed read-to-helper proof")
	}
	report := CallerIdentityReport{}
	observed := newCallerReadObservations(&report)
	observeDirectCheckBody(p, bodies[handler], &observed)
	if len(report.Reads) != 2 || report.Reads[1] != proof.read {
		t.Fatalf("proof %v does not identify the guarded read in %v", proof.read, report.Reads)
	}
	evidence := callerDeclarationEvidence{
		readSet:       observed.readSet,
		narrow:        map[string]bool{checkNarrowingRPC: true},
		appliedNarrow: map[CallerIdentityRead]bool{proof.read: true},
	}
	findings := evidence.findings(report.Reads, nil)
	if len(findings) != 1 || !strings.HasPrefix(findings[0], report.Reads[0].Coordinate+": ") {
		t.Fatalf("expected the other read to be uncovered, got %v", findings)
	}
}

func newCallerProofFixture(t *testing.T) (*surfaceProgram, func(path, source string) *surfaceSrcPkg) {
	t.Helper()
	p := &surfaceProgram{fset: token.NewFileSet(), byPath: map[string]*surfaceSrcPkg{}}
	imports := callerFixtureImporter{}
	return p, func(path, source string) *surfaceSrcPkg {
		t.Helper()
		f, err := parser.ParseFile(p.fset, path+"/fixture.go", source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files := []*ast.File{f}
		info := &types.Info{
			Defs:       map[*ast.Ident]types.Object{},
			Uses:       map[*ast.Ident]types.Object{},
			Types:      map[ast.Expr]types.TypeAndValue{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
		}
		pkg, err := (&types.Config{Importer: imports}).Check(path, p.fset, files, info)
		if err != nil {
			t.Fatal(err)
		}
		imports[path] = pkg
		sp := &surfaceSrcPkg{types: pkg, files: files, info: info}
		p.byPath[path] = sp
		return sp
	}
}
