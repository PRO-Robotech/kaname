// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzmap_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/scanner"
	"go/token"
	"io/fs"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

const (
	bindingCreateApp          = "internal/apps/kaname/api/access_binding/"
	bindingCreateRepo         = "internal/repo/kaname/pg/"
	bindingCreatePolicySource = "internal/grantpolicy/binding_creation_grant.go"
	bindingCreateUC           = "CreateAccessBindingUseCase"
	bindingCreateSeat         = "EnrolledBindingCreation"
	bindingCreateRunners      = "GrantPolicyWriters"
)

type bindingCreateRouteCheck struct {
	file, receiver, name, evidence string
	check                          func([]ast.Stmt) bool
}

// verifyCatalogBindingCreateRoute joins the typed catalogue gates to the
// production statements that select and invoke them. Each check names its
// enclosing function and inspects direct statements in the relevant block.
func verifyCatalogBindingCreateRoute(root fs.FS) []string {
	fset := token.NewFileSet()
	files := make(map[string]*ast.File)
	checks := []bindingCreateRouteCheck{
		{"cmd/kaname/grpc_register.go", "", "registerPublicServices", "public service registration", bindingCreateOrdered(`
			if svcs != nil && svcs.accessBindingHandler != nil {
				iamv1.RegisterAccessBindingServiceServer(srv, svcs.accessBindingHandler)
			}`)},
		{"cmd/kaname/serve.go", "", "runServe", "Gen1 protected startup", bindingCreateOrdered(`
			if err := wireGen1BindingCreation(ctx, svcs.accessBindingHandler, enrolledBindingMetadata); err != nil {
				return startupFailureAt(err)
			}`)},
		{"cmd/kaname/serve.go", "", "runServe", "Gen1 ordinary startup", func(body []ast.Stmt) bool {
			const install = `
				bindingDecisions, bindingErr := kanamepg.NewGrantPolicyWriters(ctx, kanameRepo, stagedCredentialBundle)
				if bindingErr != nil {
					return startupFailureAt(fmt.Errorf("binding create authority participant: %w", bindingErr))
				}
				svcs.accessBindingHandler.WithBindingCreateDecisions(bindingDecisions)
			`
			for _, stmt := range body {
				if branch, ok := stmt.(*ast.IfStmt); ok &&
					bindingCreateIf(branch, "cfg.AuthorityProtocol.Participant() && fullStartup == nil") &&
					bindingCreatePrefix(branch.Body.List, install) {
					return true
				}
				if _, terminal := stmt.(*ast.ReturnStmt); terminal {
					return false
				}
			}
			return false
		}},
		{"cmd/kaname/serve.go", "", "runServe", "FULL startup", func(body []ast.Stmt) bool {
			want := bindingCreateOrdered(`
				participants, composeErr := wireFullStartupServices(ctx, fullStartup, kanameRepo, svcs, pool, roleDependencies...)
			`)
			for _, stmt := range body {
				if branch, ok := stmt.(*ast.IfStmt); ok && bindingCreateIf(branch, "fullStartup != nil") && want(branch.Body.List) {
					return true
				}
			}
			return false
		}},
		{"cmd/kaname/full_startup.go", "", "wireFullStartupServices", "FULL source selection", bindingCreateOrdered(`
			if profile.publication != nil {
				return wirePublishedFullStartupServices(ctx, profile.publication, svcs)
			}
			svcs.accessBindingHandler.WithBindingDecisions(writers).WithBindingWithdrawal(stages)
		`)},
		{"cmd/kaname/full_startup.go", "", "wirePublishedFullStartupServices", "published FULL runner", bindingCreateOrdered(`
			writers := publication.writers
			svcs.accessBindingHandler.WithBindingDecisions(writers).WithBindingWithdrawal(writers)
		`)},
		{"cmd/kaname/catalog_publication_policy_writers.go", "publishedWriterGenerations", "RunBindingAuthorizationDecision", "published FULL admission forwarding", bindingCreateOrdered(`
			return generation.policy.writers.RunBindingAuthorizationDecision(pinned, actor, proposed, create, delegated, tuples, apply)
		`)},
		{"cmd/kaname/catalog_publication_policy_writers.go", "publishedWriterGenerations", "RunBindingDecision", "published FULL direct forwarding", bindingCreateOrdered(`
			return generation.policy.writers.RunBindingDecision(pinned, actor, proposed, create, tuples, apply)
		`)},
		{"cmd/kaname/catalog_publication_policy_writers.go", "publishedWriterGenerations", "RunDelegatedBindingDecision", "published FULL delegated forwarding", bindingCreateOrdered(`
			return generation.policy.writers.RunDelegatedBindingDecision(pinned, actor, proposed, tuples, apply)
		`)},
		{"cmd/kaname/role_policy_pool_startup.go", "", "wireGen1BindingCreation", "signed command installation", bindingCreateOrdered(`
			writer, err := kanamepg.NewEnrolledBindingCreation(ctx, seat)
			if err != nil {
				return fmt.Errorf("binding creation role-writer enrollment: %w", err)
			}
			h.WithEnrolledBindingCreation(writer)
		`)},
		{bindingCreateApp + "handler.go", "Handler", "Create", "public use-case dispatch", bindingCreateOrdered(`
			op, err := h.create.Execute(ctx, b)
			if err != nil { return nil, err }
			return shared.OperationToProto(op), nil
		`)},
		{bindingCreateApp + "binding_decision.go", "Handler", "WithBindingDecisions", "FULL handler runner", func(body []ast.Stmt) bool {
			return bindingCreatePrefix(body, `h.WithBindingCreateDecisions(p)`)
		}},
		{bindingCreateApp + "binding_decision.go", "Handler", "WithBindingCreateDecisions", "handler Create runner", func(body []ast.Stmt) bool {
			return bindingCreateExact(body, `h.create.WithBindingDecisions(p)`)
		}},
		{bindingCreateApp + "binding_decision.go", bindingCreateUC, "WithBindingDecisions", "FULL use-case runner", bindingCreateOrdered(`
			u.decisions = p
			return u
		`)},
		{bindingCreateApp + "binding_decision.go", "Handler", "WithEnrolledBindingCreation", "Gen1 handler writer", bindingCreateOrdered(`
			h.create.WithEnrolledBindingCreation(writer)
		`)},
		{bindingCreateApp + "binding_decision.go", bindingCreateUC, "WithEnrolledBindingCreation", "Gen1 use-case writer", bindingCreateOrdered(`
			u.enrolled = writer
			return u
		`)},
		{bindingCreateApp + "create.go", bindingCreateUC, "Execute", "admission before operation and LRO dispatch", bindingCreateAdmissionRoute},
		{bindingCreateApp + "create.go", bindingCreateUC, "doCreate", "worker mode selection", bindingCreateOrdered(`
			if u.enrolled != nil && len(b.AccessLabels) != 0 { return u.doEnrolledCreate(ctx, b) }
			if u.decisions != nil { return u.doCreateDecision(ctx, b, actor) }
		`)},
		{bindingCreateApp + "create_grant_policy.go", "", "CreateGrantDeclaration", "FULL catalogue plan identity", bindingCreateOrdered(`
			plan := createGrantPolicy
			return grantpolicy.CatalogDeclaration{
				FullMethod: iamv1.AccessBindingService_Create_FullMethodName,
				Effect: grantpolicy.ChangesHoldersAndTier,
				Direction: grantpolicy.ExpandsOrMixesAccess,
				BindingCreation: &plan,
			}
		`)},
		{bindingCreateApp + "binding_decision.go", bindingCreateUC, "checkBindingDecision", "FULL admission checks and delegation receipt", bindingCreateFullAdmission},
		{bindingCreateApp + "binding_decision.go", bindingCreateUC, "doCreateDecision", "FULL write checks and delegation receipt", bindingCreateFullWrite},
		{bindingCreateApp + "delegated_binding_decision.go", "", "requireDelegatedBindingDecision", "delegated Grant on the captured delegation", bindingCreateDelegatedGrant},
		{bindingCreateApp + "binding_decision.go", bindingCreateUC, "doEnrolledCreate", "signed write dispatch", bindingCreateOrdered(`
			created, role, err := u.enrolled.CreateProtectedBinding(ctx, actor, b, buildSubjectsDecisionTuples,
				func(ctx context.Context, r kaname.Reader, role domain.Role, binding domain.AccessBinding) error {
					return u.validateStructuralGatesIn(ctx, r, role, binding)
				})
			if err != nil { return nil, bindingDecisionError(err) }
			u.afterCreatedBinding(ctx, bindingCreationResult{binding: created, role: role})
			return marshalAB(created)
		`)},
		{bindingCreateRepo + "binding_creation_gen1.go", "", "ProtectedBindingCreationGrantProof", "Gen1 catalogue gate identity", bindingCreateOrdered(`
			return protectedBindingCreationGrant
		`)},
		{bindingCreateRepo + "binding_creation_gen1.go", bindingCreateSeat, "CheckProtectedBindingCreation", "signed command admission flag", bindingCreateOrdered(`
			_, _, err := e.run(ctx, actor, b, tuples, nil, true)
			return err
		`)},
		{bindingCreateRepo + "binding_creation_gen1.go", bindingCreateSeat, "CreateProtectedBinding", "signed command write flag", bindingCreateOrdered(`
			return e.run(ctx, actor, b, tuples, validate, false)
		`)},
		{bindingCreateRepo + "binding_creation_gen1.go", bindingCreateSeat, "run", "signed command passed to the fenced runner", func(body []ast.Stmt) bool {
			return bindingCreateInLoop(body, bindingCreateOrdered(`
					enrolled := &enrolledBindingCreateAttempt{seat: e.seat, validate: validate}
					last = bindingGen1CreateError(e.seat.policy.bindingDecisionOnce(ctx, actor, b, true, nil, nil, checkOnly, tuples, nil, enrolled, nil), b)
					if last == nil { return enrolled.created, enrolled.role, nil }
			`))
		}},
		{bindingCreateRepo + "binding_creation_gen1.go", "enrolledBindingCreateAttempt", "apply", "Gen1 admission and write Grant before signed SQL", bindingCreateSignedApply},
		{bindingCreateRepo + "binding_decision.go", bindingCreateRunners, "RunBindingAuthorizationDecision", "FULL admission runner mode and delegation selector", bindingCreateOrdered(`
			if delegated {
				if !create || actor.Type != domain.SubjectTypeServiceAccount { return iamerr.ErrPermissionDenied }
				captured := proposed.DelegationID
				return p.runBindingDecision(ctx, actor, proposed, true, &captured, nil, true, tuples, apply)
			}
			return p.runBindingDecision(ctx, actor, proposed, create, nil, nil, true, tuples, apply)
		`)},
		{bindingCreateRepo + "binding_decision.go", bindingCreateRunners, "RunBindingDecision", "FULL direct write runner mode", bindingCreateOrdered(`
			return p.runBindingDecision(ctx, actor, proposed, create, nil, nil, false, tuples, apply)
		`)},
		{bindingCreateRepo + "binding_decision.go", bindingCreateRunners, "RunDelegatedBindingDecision", "FULL delegated write runner receipt", bindingCreateOrdered(`
			captured := proposed.DelegationID
			return p.runBindingDecision(ctx, actor, proposed, true, &captured, nil, false, tuples, apply)
		`)},
		{bindingCreateRepo + "binding_decision.go", bindingCreateRunners, "runBindingDecision", "FULL callback passed to the fenced runner", bindingCreateFullRetryDispatch},
		{bindingCreateRepo + "binding_decision.go", "", "runBindingDecisionAttempts", "FULL retry runs the same fenced callback", bindingCreateFullRetryAttempt},
		{bindingCreateRepo + "binding_decision.go", bindingCreateRunners, "bindingDecisionOnce", "fenced Grant dispatch and commit ordering", bindingCreateOrdered(`
			callback, err := newBindingCallbackWriter(semantic, plan, b, role, create, !checkOnly)
			if err != nil { return err }
			if enrolled != nil {
				err = enrolled.apply(ctx, w.tx, callback, b, role, actor, checkOnly)
			} else {
				err = apply(ctx, callback, b, role)
			}
			if err != nil {
				if objectGrant != nil && errors.Is(err, kaname.ErrCapturedProducerInsufficient) { return iamerr.ErrPermissionDenied }
				return err
			}
			if checkOnly {
				rollback := w.Rollback(ctx)
				if rollback == pgx.ErrTxClosed { return rollback }
				return preparedEntryFailure(nil, rollback)
			}
			return w.Commit(ctx)
		`)},
		{bindingCreatePolicySource, "", "NewFullBindingCreationGrantPlan", "FULL executable gate construction", bindingCreateOrdered(`
			return FullBindingCreationGrantPlan{
				Direct: bindingCreationGrantChecks(FullDirectBindingCreation, requireDirectBindingCreation),
				Delegated: bindingCreationGrantChecks(FullDelegatedBindingCreation, delegated),
			}
		`)},
		{bindingCreatePolicySource, "", "NewProtectedBindingCreationGrant", "Gen1 executable gate construction", bindingCreateOrdered(`
			return bindingCreationGrantChecks(Gen1ProtectedBindingCreation, requireDirectBindingCreation)
		`)},
		{bindingCreatePolicySource, "BindingCreationGrantGate", "Require", "Grant gate invokes its check", bindingCreateOrdered(`
			if g.check == nil { return unavailable() }
			return g.check(ctx, w, actor, held, role)
		`)},
		{bindingCreatePolicySource, "", "requireDirectBindingCreation", "Grant on the fenced binding", bindingCreateOrdered(`
			return RequireBinding(ctx, w, actor, granteffect.Binding{
				SourceID: string(held.ID), Role: role, Scope: domain.ScopeAnchor{Type: string(held.ResourceType), ID: held.ResourceID},
				Target: held.Target, Subjects: held.Subjects, CapabilityVersion: 1,
			})
		`)},
	}

	findings := make([]string, 0)
	read := func(path string) *ast.File {
		if file, exists := files[path]; exists {
			return file
		}
		body, err := fs.ReadFile(root, path)
		if err == nil {
			files[path], err = parser.ParseFile(fset, path, body, 0)
		}
		if err != nil {
			findings = append(findings, fmt.Sprintf("не удалось прочитать маршрут Grant из %s: %v", path, err))
			files[path] = nil
		}
		return files[path]
	}
	for _, check := range checks {
		file := read(check.file)
		if file == nil {
			continue
		}
		body := bindingCreateFunction(file, check.receiver, check.name)
		valid := check.check(body)
		if check.file == bindingCreateRepo+"binding_creation_gen1.go" &&
			(check.name == "ProtectedBindingCreationGrantProof" || check.name == "apply") {
			valid = valid && bindingCreatePackagePolicy(body, "protectedBindingCreationGrant", file.Scope.Lookup("protectedBindingCreationGrant"))
		}
		if check.file == bindingCreateApp+"create_grant_policy.go" && check.name == "CreateGrantDeclaration" {
			valid = valid && bindingCreatePackagePolicy(body, "createGrantPolicy", file.Scope.Lookup("createGrantPolicy"))
		}
		if check.file == bindingCreateRepo+"binding_decision.go" && check.name == "runBindingDecision" {
			valid = valid && bindingCreatePackagePolicy(body, "runBindingDecisionAttempts", file.Scope.Lookup("runBindingDecisionAttempts"))
		}
		if !valid {
			name := check.name
			if check.receiver != "" {
				name = check.receiver + "." + name
			}
			findings = append(findings, fmt.Sprintf("маршрут Grant %s: %s (%s)", check.evidence, name, check.file))
		}
	}
	for _, policy := range []struct{ file, variable, initializer string }{
		{bindingCreateApp + "create_grant_policy.go", "createGrantPolicy", "grantpolicy.NewFullBindingCreationGrantPlan(requireDelegatedBindingDecision)"},
		{bindingCreateRepo + "binding_creation_gen1.go", "protectedBindingCreationGrant", "grantpolicy.NewProtectedBindingCreationGrant()"},
	} {
		file := read(policy.file)
		if file != nil && !bindingCreatePolicy(file, policy.variable, policy.initializer) {
			findings = append(findings, fmt.Sprintf("маршрут Grant: отсутствует инициализация %s в %s", policy.variable, policy.file))
		}
	}
	return findings
}

func bindingCreateFullRetryDispatch(body []ast.Stmt) bool {
	// Подтверждённый откат создания обрабатывается и при приёме запроса.
	return bindingCreateOrdered(`
		return runBindingDecisionAttempts(ctx, create, func(previous error) error {
			return p.bindingDecisionOnce(ctx, actor, proposed, create, captured, metadata, checkOnly, tuples, apply, nil, previous)
		})
	`)(body)
}

func bindingCreateFullRetryAttempt(body []ast.Stmt) bool {
	callbackUses := 0
	ast.Inspect(&ast.BlockStmt{List: body}, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && id.Name == "once" {
			callbackUses++
		}
		return true
	})
	return callbackUses == 1 && bindingCreateInLoop(body, bindingCreateOrdered(`
		last = once(last)
		if last == nil { return nil }
	`))
}

func bindingCreateAdmissionRoute(body []ast.Stmt) bool {
	gen1 := bindingCreateBranch(body, "u.enrolled != nil && len(b.AccessLabels) != 0")
	if gen1 == nil || !bindingCreateExact(gen1.Body.List, `
		actor, err := bindingDecisionActor(ctx)
		if err != nil { return nil, err }
		if err = u.enrolled.CheckProtectedBindingCreation(ctx, actor, b, buildSubjectsDecisionTuples); err != nil {
			return nil, bindingDecisionError(err)
		}
	`) {
		return false
	}
	full, ok := gen1.Else.(*ast.IfStmt)
	if !ok || !bindingCreateEqual(full.Cond, bindingCreateExpr("u.decisions != nil")) ||
		!bindingCreateExact(full.Body.List, `
			admissionCtx := ctx
			var failure *kanamerepo.BindingCreateFailure
			if u.logger != nil && len(b.AccessLabels) == 0 {
				admissionCtx, failure = kanamerepo.WithBindingCreateFailure(ctx)
			}
			id, err := u.checkBindingDecision(admissionCtx, b)
			if err != nil {
				if failure != nil && failure.Stage != "" && status.Code(err) == codes.Aborted {
					u.logger.WarnContext(ctx, "access_binding create admission aborted",
						"stage", failure.Stage, "class", failure.Class, "sqlstate", failure.SQLState,
						"serialization_source", failure.SerializationSource)
				}
				return nil, err
			}
			b.DelegationID = id
		`) {
		return false
	}

	tail := body[slices.Index(body, ast.Stmt(gen1))+1:]
	want := bindingCreateExpr("operations.Run(ctx, u.opsRepo, op.ID, worker)").(*ast.CallExpr)
	if !bindingCreateValidatedRole(tail) {
		return false
	}
	operation := bindingCreateOrdered(`
  parent := domain.ResourceRef{Type: domain.ScopeTypeToDotted(string(b.ResourceType)), ID: b.ResourceID}
  attachOperation, err := shared.AdmitResourceCreation(shared.WithOperationParent(ctx, parent), u.opsRepo, op)
  if err != nil { return nil, err }
 `)
	for i, stmt := range tail {
		expr, ok := stmt.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := expr.X.(*ast.CallExpr)
		if !ok || len(call.Args) != len(want.Args) || !bindingCreateEqual(call.Fun, want.Fun) {
			continue
		}
		worker, ok := call.Args[3].(*ast.FuncLit)
		if ok && slices.EqualFunc(call.Args[:3], want.Args[:3], func(a, b ast.Expr) bool { return bindingCreateEqual(a, b) }) {
			return operation(tail[:i]) && bindingCreateOrdered(`
				ctx = attachOperation(ctx)
				ctx = operations.WithPrincipal(ctx, principal)
				res, derr = u.doCreate(ctx, b, actor)
				return res, derr
			`)(worker.Body.List)
		}
	}
	return false
}

// These checks must be consecutive after admission. The global selector
// is judged on the role actually read by the structural gate.
func bindingCreateValidatedRole(body []ast.Stmt) bool {
	return bindingCreatePrefix(body, `
  role, err := u.validateStructuralGates(ctx,b)
  if err != nil {return nil,err}
  if err := u.validateSystemClassGates(ctx,b); err != nil {return nil,err}
  if err := validateGlobalAllSelector(b,role); err != nil {return nil,err}
 `)
}

func bindingCreateFullAdmission(body []ast.Stmt) bool {
	return bindingCreatePackagePolicy(body, "createGrantPolicy", nil) && bindingCreateExact(body, `
		actor, err := bindingDecisionActor(ctx)
		if err != nil { return "", err }
		checker, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
		if !ok { return "", authzguard.PermissionDenied() }
		err = checker.RunBindingAuthorizationDecision(ctx, actor, b, true, false, buildSubjectsDecisionTuples, func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
			return createGrantPolicy.Direct.Admission.Require(ctx, w, actor, current, r)
		})
		if err == nil { return "", nil }
		if len(b.AccessLabels) != 0 || (!errors.Is(err, iamerr.ErrPermissionDenied) && !isPermissionDenied(err)) {
			return "", bindingDecisionError(err)
		}
		runner, ok := u.decisions.(kaname.BindingAuthorizationDecisionRunner)
		if !ok || u.delegated == nil { return "", bindingDecisionError(err) }
		var captured domain.GrantDelegationID
		err = runner.RunBindingAuthorizationDecision(ctx, actor, b, true, true, buildSubjectsDecisionTuples, func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, r domain.Role) error {
			if err := createGrantPolicy.Delegated.Admission.Require(ctx, w, actor, current, r); err != nil {
				return err
			}
			captured = current.DelegationID
			return nil
		})
		if err != nil { return "", bindingDecisionError(err) }
		return captured, nil
	`)
}

func bindingCreateDelegatedGrant(body []ast.Stmt) bool {
	want := bindingCreateStatements(`
		creator := domain.Subject{Type: creatorType, ID: domain.SubjectID(d.DelegatedBy.ID)}
		err = grantpolicy.RequireScopeAdministration(ctx, w, creator, domain.ScopeAnchor{Type: "account", ID: string(d.AccountID)})
		if errors.Is(err, kaname.ErrSourceActorMissing) { return authzguard.PermissionDenied() }
		return err
	`)
	decisionAt := len(body) - len(want)
	return decisionAt >= 0 && bindingCreateOrdered(`
		d, err := w.AccessBindings().GrantDelegations().Get(ctx, b.DelegationID)
	`)(body[:decisionAt]) && slices.EqualFunc(body[decisionAt:], want, func(a, b ast.Stmt) bool {
		return bindingCreateEqual(a, b)
	})
}

func bindingCreateFullWrite(body []ast.Stmt) bool {
	apply, afterApply := bindingCreateCallback(body, "apply")
	if apply == nil || !bindingCreatePackagePolicy(body, "createGrantPolicy", nil) || !bindingCreatePrefix(apply.Body.List, `
		if b.DelegationID != "" {
			if current.DelegationID != b.DelegationID || u.delegated == nil { return authzguard.PermissionDenied() }
			if err := createGrantPolicy.Delegated.Write.Require(ctx, w, actor, current, r); err != nil { return err }
		} else {
			if current.DelegationID != "" { return authzguard.PermissionDenied() }
			if err := createGrantPolicy.Direct.Write.Require(ctx, w, actor, current, r); err != nil { return err }
		}
	`) || !bindingCreateOrdered(`
		if err := u.validateStructuralGatesIn(ctx, w, r, current); err != nil { return err }
		created, err = u.writeCreatedBinding(ctx, w, current, auditActor, true)
		return err
	`)(apply.Body.List) {
		return false
	}
	// Dispatch immediately after the declaration keeps the same apply binding
	// in scope for both runners.
	return bindingCreatePrefix(afterApply, `
		if b.DelegationID != "" {
			runner, ok := u.decisions.(kaname.DelegatedBindingDecisionRunner)
			if !ok { return nil, authzguard.PermissionDenied() }
			err = runner.RunDelegatedBindingDecision(ctx, actor, b, buildSubjectsDecisionTuples, apply)
		} else {
			err = u.decisions.RunBindingDecision(ctx, actor, b, true, buildSubjectsDecisionTuples, apply)
		}
	`) && bindingCreateOrdered(`
		if err != nil { return nil, bindingDecisionError(err) }
		u.afterCreatedBinding(ctx, created)
		return marshalAB(created.binding)
	`)(afterApply[1:])
}

func bindingCreateSignedApply(body []ast.Stmt) bool {
	return bindingCreatePrefix(body, `
		if checkOnly { return protectedBindingCreationGrant.Admission.Require(ctx, w, actor, b, role) }
		if err := protectedBindingCreationGrant.Write.Require(ctx, w, actor, b, role); err != nil { return err }
	`) && bindingCreateOrdered(`
		if err := e.validate(ctx, w, role, b); err != nil { return err }
		created, err := scanAB(tx.QueryRow(ctx, "SELECT "+abCols+" FROM kaname.authority_binding_gen1_create_apply_v1($1::timestamptz)", at))
		if err != nil { return err }
	`)(body)
}

func bindingCreateFunction(file *ast.File, receiver, name string) []ast.Stmt {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name || fn.Body == nil {
			continue
		}
		if receiver == "" && fn.Recv == nil {
			return fn.Body.List
		}
		if fn.Recv == nil {
			continue
		}
		recv := fn.Recv.List[0].Type
		if ptr, ok := recv.(*ast.StarExpr); ok {
			recv = ptr.X
		}
		if id, ok := recv.(*ast.Ident); ok && id.Name == receiver {
			return fn.Body.List
		}
	}
	return nil
}

func bindingCreatePolicy(file *ast.File, variable, initializer string) bool {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			if len(value.Names) == 1 && len(value.Values) == 1 && value.Names[0].Name == variable {
				return bindingCreateEqual(value.Values[0], bindingCreateExpr(initializer))
			}
		}
	}
	return false
}

func bindingCreateBranch(body []ast.Stmt, cond string) *ast.IfStmt {
	for _, stmt := range body {
		branch, ok := stmt.(*ast.IfStmt)
		if ok && bindingCreateIf(branch, cond) {
			return branch
		}
		if _, terminal := stmt.(*ast.ReturnStmt); terminal {
			return nil
		}
	}
	return nil
}

func bindingCreateIf(branch *ast.IfStmt, cond string) bool {
	return branch.Init == nil && bindingCreateEqual(branch.Cond, bindingCreateExpr(cond))
}

func bindingCreateInLoop(body []ast.Stmt, check func([]ast.Stmt) bool) bool {
	for _, stmt := range body {
		if loop, ok := stmt.(*ast.ForStmt); ok && check(loop.Body.List) {
			return true
		}
		if _, terminal := stmt.(*ast.ReturnStmt); terminal {
			return false
		}
	}
	return false
}

// The parser resolves same-file identifiers. A reference to the FULL policy
// in binding_decision.go has no same-file binding. Reject local shadowing.
func bindingCreatePackagePolicy(body []ast.Stmt, name string, policy *ast.Object) bool {
	valid := true
	ast.Inspect(&ast.BlockStmt{List: body}, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && id.Name == name && id.Obj != policy {
			valid = false
		}
		return valid
	})
	return valid
}

func bindingCreateCallback(body []ast.Stmt, name string) (*ast.FuncLit, []ast.Stmt) {
	for i, stmt := range body {
		if _, terminal := stmt.(*ast.ReturnStmt); terminal {
			break
		}
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			continue
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if ok && id.Name == name {
			callback, _ := assign.Rhs[0].(*ast.FuncLit)
			return callback, body[i+1:]
		}
	}
	return nil, nil
}

func bindingCreateOrdered(sample string) func([]ast.Stmt) bool {
	want := bindingCreateStatements(sample)
	return func(body []ast.Stmt) bool {
		index := 0
		for _, stmt := range body {
			if bindingCreateEqual(stmt, want[index]) {
				index++
				if index == len(want) {
					return true
				}
				continue
			}
			// A later statement cannot supply missing evidence after a direct return.
			if _, terminal := stmt.(*ast.ReturnStmt); terminal {
				return false
			}
		}
		return false
	}
}

func bindingCreatePrefix(body []ast.Stmt, sample string) bool {
	want := bindingCreateStatements(sample)
	return len(body) >= len(want) && slices.EqualFunc(body[:len(want)], want, func(a, b ast.Stmt) bool {
		return bindingCreateEqual(a, b)
	})
}

func bindingCreateExact(body []ast.Stmt, sample string) bool {
	want := bindingCreateStatements(sample)
	return slices.EqualFunc(body, want, func(a, b ast.Stmt) bool { return bindingCreateEqual(a, b) })
}

func bindingCreateStatements(sample string) []ast.Stmt {
	return bindingCreateExpr("func() {\n" + sample + "\n}").(*ast.FuncLit).Body.List
}

func bindingCreateExpr(sample string) ast.Expr {
	expr, err := parser.ParseExpr(sample)
	if err != nil {
		panic(err)
	}
	return expr
}

// Compare tokens of parsed AST nodes. Original comments, string matches in
// unrelated nodes and formatting cannot stand in for a statement at its site.
func bindingCreateEqual(a, b ast.Node) bool {
	return reflect.TypeOf(a) == reflect.TypeOf(b) && slices.Equal(bindingCreateTokens(a), bindingCreateTokens(b))
}

func bindingCreateTokens(node ast.Node) []string {
	fset := token.NewFileSet()
	var buf strings.Builder
	if err := printer.Fprint(&buf, fset, node); err != nil {
		panic(err)
	}
	src := []byte(buf.String())
	var scan scanner.Scanner
	scan.Init(fset.AddFile("", -1, len(src)), src, nil, 0)
	var tokens []string
	for {
		_, tok, literal := scan.Scan()
		if tok == token.EOF {
			return tokens
		}
		if tok == token.SEMICOLON {
			continue
		}
		if tok == token.STRING {
			literal, _ = strconv.Unquote(literal)
		}
		tokens = append(tokens, tok.String()+literal)
	}
}
