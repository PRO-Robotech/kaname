// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzmap_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCatalogBindingCreateFullAdmissionSource(t *testing.T) {
	const admission = `
		actor, err := bindingDecisionActor(ctx)
		if err != nil { return "", err }
		checker, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
		if !ok { return "", authzguard.PermissionDenied() }
		err = checker.RunBindingAuthorizationDecision(ctx, actor, b, true, false, buildSubjectsDecisionTuples,
			func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
				return createGrantPolicy.Direct.Admission.Require(ctx, w, actor, current, r)
			})
		if err == nil { return "", nil }
		if len(b.AccessLabels) != 0 || (!errors.Is(err, iamerr.ErrPermissionDenied) && !isPermissionDenied(err)) {
			return "", bindingDecisionError(err)
		}
		runner, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
		if !ok || u.delegated == nil { return "", bindingDecisionError(err) }
		var captured domain.GrantDelegationID
		err = runner.RunBindingAuthorizationDecision(ctx, actor, b, true, true, buildSubjectsDecisionTuples,
			func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
				if err := createGrantPolicy.Delegated.Admission.Require(ctx, w, actor, current, r); err != nil { return err }
				captured = current.DelegationID
				return nil
			})
		if err != nil { return "", bindingDecisionError(err) }
		return captured, nil
	`
	require.True(t, bindingCreateFullAdmission(parseBindingCreateRouteFixture(t, admission)))
	for _, test := range []struct{ name, before, after string }{
		{"direct check in comment", "return createGrantPolicy.Direct.Admission.Require(ctx, w, actor, current, r)",
			"// return createGrantPolicy.Direct.Admission.Require(ctx, w, actor, current, r)\nreturn nil"},
		{"delegated check uses direct gate", "createGrantPolicy.Delegated.Admission", "createGrantPolicy.Direct.Admission"},
		{"delegated receipt from proposal", "captured = current.DelegationID", "captured = b.DelegationID"},
		{"delegated check uses wrong runner flag", "b, true, true, buildSubjectsDecisionTuples", "b, true, false, buildSubjectsDecisionTuples"},
		{"local policy shadows catalogue policy", "checker, ok := u.decisions.", "createGrantPolicy := otherPolicy\nchecker, ok := u.decisions."},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := replaceBindingCreateRouteFixture(t, admission, test.before, test.after)
			require.False(t, bindingCreateFullAdmission(body))
		})
	}
}

func TestCatalogBindingCreateDelegatedGrantSource(t *testing.T) {
	const decision = `
		d, err := w.AccessBindings().GrantDelegations().Get(ctx, b.DelegationID)
		if err != nil { return denyOnNotFound(err) }
		creator := domain.Subject{Type: creatorType, ID: domain.SubjectID(d.DelegatedBy.ID)}
		err = grantpolicy.RequireScopeAdministration(ctx, w, creator, domain.ScopeAnchor{Type: "account", ID: string(d.AccountID)})
		if errors.Is(err, kaname.ErrSourceActorMissing) { return authzguard.PermissionDenied() }
		return err
	`
	require.True(t, bindingCreateDelegatedGrant(parseBindingCreateRouteFixture(t, decision)))
	for _, test := range []struct{ name, before, after string }{
		{"uses delegate authority", "ctx, w, creator,", "ctx, w, actor,"},
		{"classifies unconfirmed provenance as absence", "kaname.ErrSourceActorMissing", "kaname.ErrSourceUnconfirmed"},
		{"allows missing creator", "return authzguard.PermissionDenied()", "return nil"},
		{"clears authority result", "if errors.Is", "err = nil\nif errors.Is"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := replaceBindingCreateRouteFixture(t, decision, test.before, test.after)
			require.False(t, bindingCreateDelegatedGrant(body))
		})
	}
}

func TestCatalogBindingCreateFullWriteSource(t *testing.T) {
	const write = `
		apply := func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
			if b.DelegationID != "" {
				if current.DelegationID != b.DelegationID || u.delegated == nil { return authzguard.PermissionDenied() }
				if err := createGrantPolicy.Delegated.Write.Require(ctx, w, actor, current, r); err != nil { return err }
			} else {
				if current.DelegationID != "" { return authzguard.PermissionDenied() }
				if err := createGrantPolicy.Direct.Write.Require(ctx, w, actor, current, r); err != nil { return err }
			}
			if err := u.validateStructuralGatesIn(ctx, w, r, current); err != nil { return err }
			created, err = u.writeCreatedBinding(ctx, w, current, auditActor, true)
			return err
		}
		if b.DelegationID != "" {
			runner, ok := u.decisions.(kaname.DelegatedBindingDecisionRunner)
			if !ok { return nil, authzguard.PermissionDenied() }
			err = runner.RunDelegatedBindingDecision(ctx, actor, b, buildSubjectsDecisionTuples, apply)
		} else {
			err = u.decisions.RunBindingDecision(ctx, actor, b, true, buildSubjectsDecisionTuples, apply)
		}
		if err != nil { return nil, bindingDecisionError(err) }
		u.afterCreatedBinding(ctx, created)
		return marshalAB(created.binding)
	`
	require.True(t, bindingCreateFullWrite(parseBindingCreateRouteFixture(t, write)))
	for _, test := range []struct{ name, before, after string }{
		{"direct callback disconnected", "u.decisions.RunBindingDecision(ctx, actor, b, true, buildSubjectsDecisionTuples, apply)",
			"u.decisions.RunBindingDecision(ctx, actor, b, true, buildSubjectsDecisionTuples, otherCallback)"},
		{"delegated receipt no longer checked", "current.DelegationID != b.DelegationID || ", ""},
		{"delegated write uses admission gate", "createGrantPolicy.Delegated.Write", "createGrantPolicy.Delegated.Admission"},
		{"write before gate", "if b.DelegationID", "created, err = u.writeCreatedBinding(ctx, w, current, auditActor, true)\nif b.DelegationID"},
		{"callback rebound before dispatch", "\n\t\tif b.DelegationID", "\n\t\tapply = otherCallback\n\t\tif b.DelegationID"},
		{"callback conditionally rebound before dispatch", "\n\t\tif b.DelegationID",
			"\n\t\tif changeCallback { apply = otherCallback }\n\t\tif b.DelegationID"},
		{"callback shadowed in direct branch", "err = u.decisions.RunBindingDecision", "apply := otherCallback\nerr = u.decisions.RunBindingDecision"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := replaceBindingCreateRouteFixture(t, write, test.before, test.after)
			require.False(t, bindingCreateFullWrite(body))
		})
	}
}

func TestCatalogBindingCreateFullRetrySource(t *testing.T) {
	const dispatch = `
		return runBindingDecisionAttempts(ctx, create, func(previous error) error {
			return p.bindingDecisionOnce(ctx, actor, proposed, create, captured, metadata, checkOnly, tuples, apply, nil, previous)
		})
	`
	require.True(t, bindingCreateFullRetryDispatch(parseBindingCreateRouteFixture(t, dispatch)))
	require.False(t, bindingCreateFullRetryDispatch(replaceBindingCreateRouteFixture(t, dispatch, "tuples, apply, nil", "tuples, otherApply, nil")))
	require.False(t, bindingCreateFullRetryDispatch(replaceBindingCreateRouteFixture(t, dispatch, "return p.bindingDecisionOnce", "return otherWriter.bindingDecisionOnce")))
	require.False(t, bindingCreateFullRetryDispatch(replaceBindingCreateRouteFixture(t, dispatch, "ctx, create, func", "ctx, create && !checkOnly, func")))
	require.False(t, bindingCreateFullRetryDispatch(replaceBindingCreateRouteFixture(t, dispatch, "ctx, create, func", "ctx, true, func")))

	const retry = `
		var last error
		for i := 0; i < authorityEntryAttempts; i++ {
			last = once(last)
			if last == nil { return nil }
		}
		return last
	`
	require.True(t, bindingCreateFullRetryAttempt(parseBindingCreateRouteFixture(t, retry)))
	require.False(t, bindingCreateFullRetryAttempt(replaceBindingCreateRouteFixture(t, retry, "last = once(last)", "last = nil")))
	require.False(t, bindingCreateFullRetryAttempt(replaceBindingCreateRouteFixture(t, retry, "last = once(last)", "once := otherAttempt\nlast = once(last)")))
	require.False(t, bindingCreateFullRetryAttempt(replaceBindingCreateRouteFixture(t, retry, "last = once(last)", "return nil\nlast = once(last)")))
}

func TestCatalogBindingCreateSignedApplySource(t *testing.T) {
	const sql = `created, err := scanAB(tx.QueryRow(ctx, "SELECT " + abCols + " FROM kaname.authority_binding_gen1_create_apply_v1($1::timestamptz)", at))`
	const apply = `
		if checkOnly { return protectedBindingCreationGrant.Admission.Require(ctx, w, actor, b, role) }
		if err := protectedBindingCreationGrant.Write.Require(ctx, w, actor, b, role); err != nil { return err }
		if err := e.validate(ctx, w, role, b); err != nil { return err }
		` + sql + `
		if err != nil { return err }
	`
	require.True(t, bindingCreateSignedApply(parseBindingCreateRouteFixture(t, apply)))
	for _, test := range []struct{ name, before, after string }{
		{"admission call replaced by text", "return protectedBindingCreationGrant.Admission.Require(ctx, w, actor, b, role)",
			"_ = \"protectedBindingCreationGrant.Admission.Require\"; return nil"},
		{"write Grant result discarded", "if err := protectedBindingCreationGrant.Write.Require(ctx, w, actor, b, role); err != nil { return err }",
			"_ = protectedBindingCreationGrant.Write.Require(ctx, w, actor, b, role)"},
		{"signed SQL before write Grant", "if err := protectedBindingCreationGrant.Write.Require",
			sql + "\nif err := protectedBindingCreationGrant.Write.Require"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := replaceBindingCreateRouteFixture(t, apply, test.before, test.after)
			require.False(t, bindingCreateSignedApply(body))
		})
	}
}

func parseBindingCreateRouteFixture(t *testing.T, body string) []ast.Stmt {
	t.Helper()
	src := "package fixture\nfunc fixture() {\n" + body + "\n}"
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", src, 0)
	require.NoError(t, err)
	return bindingCreateFunction(file, "", "fixture")
}

func replaceBindingCreateRouteFixture(t *testing.T, body, before, after string) []ast.Stmt {
	t.Helper()
	require.Contains(t, body, before)
	return parseBindingCreateRouteFixture(t, strings.Replace(body, before, after, 1))
}

func TestCatalogBindingCreateUsesTheValidatedRoleBeforeOperation(t *testing.T) {
	const source = `
 role, err := u.validateStructuralGates(ctx,b)
 if err != nil {return nil,err}
 if err := u.validateSystemClassGates(ctx,b); err != nil {return nil,err}
 if err := validateGlobalAllSelector(b,role); err != nil {return nil,err}
 if err := u.opsRepo.Create(ctx,op);err!=nil{return nil,err}
 `
	require.True(t, bindingCreateValidatedRole(parseBindingCreateRouteFixture(t, source)))
	for _, change := range []struct{ name, before, after string }{
		{"cleared error", "if err != nil", "err=nil; if err != nil"},
		{"other role", "validateGlobalAllSelector(b,role)", "validateGlobalAllSelector(b,other)"},
		{"skipped class gate", "if err := u.validateSystemClassGates(ctx,b); err != nil {return nil,err}", ""},
		{"early operation", "role, err :=", "u.opsRepo.Create(ctx,op); role, err :="},
	} {
		t.Run(change.name, func(t *testing.T) {
			require.False(t, bindingCreateValidatedRole(replaceBindingCreateRouteFixture(t, source, change.before, change.after)))
		})
	}
}
