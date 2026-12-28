// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/token"
	"slices"
	"strconv"
	"strings"
)

// Keep proof and COMMIT in source order and bind each to its transaction.
// A callback or conditional arm is a distinct path, including close calls
// on read snapshots and the admission-only or expiry paths.
func operationInventoryTransactionEdge(kind string, call *ast.CallExpr, parents []ast.Node) string {
	target := "<missing>"
	if kind == "commit" {
		if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			target = operationInventoryExpression(selector.X)
		}
	} else if len(call.Args) >= 2 {
		target = operationInventoryExpression(call.Args[1])
	}
	path := operationInventoryControlPath(call, parents)
	disposition := operationInventoryErrorDisposition(call, parents)
	return kind + "(" + target + "):" + disposition + path
}

func operationInventoryExpression(expr ast.Expr) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, token.NewFileSet(), ast.Unparen(expr)); err != nil {
		panic(err)
	}
	return strings.Join(strings.Fields(buf.String()), "")
}

func operationInventoryControlPath(node ast.Node, parents []ast.Node) string {
	var path []string
	for i, parent := range parents {
		child := node
		if i+1 < len(parents) {
			child = parents[i+1]
		}
		switch scope := parent.(type) {
		case *ast.FuncLit:
			if i == 0 {
				path = append(path, "callback")
				continue
			}
			switch owner := parents[i-1].(type) {
			case *ast.CallExpr:
				if owner.Fun == scope {
					path = append(path, "immediate")
				} else {
					symbol := operationInventorySymbol(owner.Fun)
					path = append(path, symbol+"#"+strconv.Itoa(slices.Index(owner.Args, ast.Expr(scope))+1))
				}
			case *ast.AssignStmt:
				path = append(path, operationInventorySymbol(owner.Lhs[0]))
			default:
				path = append(path, "callback")
			}
		case *ast.IfStmt:
			if child == scope.Body {
				path = append(path, "+"+operationInventoryExpression(scope.Cond))
			}
			if child == scope.Else {
				path = append(path, "-"+operationInventoryExpression(scope.Cond))
			}
		case *ast.CaseClause:
			var cases []string
			for _, expr := range scope.List {
				cases = append(cases, operationInventoryExpression(expr))
			}
			path = append(path, "case("+strings.Join(cases, ",")+")")
		case *ast.ForStmt:
			path = append(path, "for")
		case *ast.RangeStmt:
			path = append(path, "range")
		case *ast.CommClause:
			path = append(path, "select")
		case *ast.GoStmt:
			path = append(path, "go")
		case *ast.DeferStmt:
			path = append(path, "defer")
		}
	}
	if len(path) == 0 {
		return ""
	}
	return "@" + strings.Join(path, "/")
}

func operationInventoryErrorDisposition(call *ast.CallExpr, parents []ast.Node) string {
	value := ast.Node(call)
	for i := len(parents) - 1; i >= 0; i-- {
		switch parent := parents[i].(type) {
		case *ast.ParenExpr:
			value = parent
			continue
		case *ast.ReturnStmt:
			if len(parent.Results) != 0 && parent.Results[len(parent.Results)-1] == value {
				return "return"
			}
			return "ignored"
		case *ast.AssignStmt:
			index := slices.Index(parent.Rhs, value.(ast.Expr))
			if index < 0 {
				return "ignored"
			}
			if len(parent.Rhs) == 1 {
				index = len(parent.Lhs) - 1
			}
			if index < 0 || index >= len(parent.Lhs) {
				return "ignored"
			}
			errName := operationInventorySymbol(parent.Lhs[index])
			if errName == "" || errName == "_" {
				return "ignored"
			}
			if i > 0 {
				guard, ok := parents[i-1].(*ast.IfStmt)
				if ok && guard.Init == parent {
					if !operationInventoryChecksError(guard, errName) {
						return "ignored"
					}
					if operationInventoryRejectsError(guard.Body, errName) {
						return "checked"
					}
					return "handled"
				}
			}
			return "assigned(" + errName + ")"
		default:
			return "ignored"
		}
	}
	return "ignored"
}

func operationInventoryChecksError(guard *ast.IfStmt, errName string) bool {
	comparison, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || comparison.Op != token.NEQ || len(guard.Body.List) == 0 {
		return false
	}
	x, y := operationInventorySymbol(ast.Unparen(comparison.X)), operationInventorySymbol(ast.Unparen(comparison.Y))
	return x == errName && y == "nil" || x == "nil" && y == errName
}

func operationInventoryRejectsError(block *ast.BlockStmt, errName string) bool {
	exit, ok := block.List[len(block.List)-1].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	var usesError bool
	ast.Inspect(exit, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && id.Name == errName {
			usesError = true
		}
		return !usesError
	})
	return usesError
}

const operationInventoryRollbackOnExit = "resultErr = shared.RollbackOperationAttempt(ctx, w, resultErr)@defer/immediate/+!committed"

// The call census tracks explicit receipts. These statements connect
// callbacks and branches that carry their errors to the owning transaction,
// including a separate read used to confirm an uncertain COMMIT.
var operationInventoryCriticalFlow = map[string][]string{
	"pg/operation_execution_result.go#operationExecution.ConfirmFailure": {
		`return e.confirmFailure(ctx, cause, "applied")`,
	},
	"pg/operation_execution_result.go#operationExecution.ConfirmRevocationFailure": {
		"if cause.GetMessage() != partialRevocationMessage { return kaname.ErrSourceUnconfirmed }",
		`return e.confirmFailure(ctx, cause, "cutoff")`,
	},
	"api/internal_iam/force_logout.go#Handler.forceLogoutCancellationConfirmed": {
		"if _, bound := shared.OperationExecutionFromContext(ctx); bound { return shared.ConfirmOperationCancellation(ctx, op) == nil }",
	},
	"shared/txworker.go#DoWithOperationTx": {
		"return doWithWriteTx(ctx, repo, func(attempt context.Context, w kanamerepo.Writer) (T, error) { value, err := action(attempt, w) if err == nil { err = RecordOperationEffect(attempt, w) } return value, err }, true)",
	},
	"shared/txworker.go#DoWithWriteTx": {
		"return doWithWriteTx(ctx, repo, action, false)",
	},
	"shared/txworker.go#doWithWriteTx": {
		"prepared, ok := repo.(kanamerepo.PreparedWriteRepository)",
		"result = zero@+ok/prepared.RunPreparedWrite#2",
		"value, err := action(attempt, w)@+ok/prepared.RunPreparedWrite#2",
		"result = value@+ok/prepared.RunPreparedWrite#2/+err==nil",
		"return err@+ok/prepared.RunPreparedWrite#2",
		"if err != nil { return zero, MapRepoErrAt(ctx, err) }@+ok",
		"return result, nil@+ok",
		"w, err := repo.Writer(ctx)",
		"committed := false",
		"if committed { return }@defer/immediate",
		"if err := RollbackOperationAttempt(ctx, w, resultErr); OperationCleanupFailed(err) { resultErr = MapRepoErr(err) }@defer/immediate/+operation",
		"return@defer/immediate/+operation",
		"_ = w.Rollback(ctx)@defer/immediate",
		"result, err := action(ctx, w)",
		"if err != nil { return zero, MapRepoErrAt(ctx, err) }",
		"if err := w.Commit(ctx); err != nil { return zero, MapRepoErrAt(ctx, err) }",
		"committed = true",
		"return result, nil",
	},
	"shared/operation_execution.go#runWithOperationTerminalGuard": {
		"dispatch = &guardedOperationClaim{operationTerminalGuard: guard, operationClaimer: claim}@+ok",
		"worker = context.WithValue(worker, operationTerminalGuardKey{}, guard)@operations.Run#4",
		"response, err := work(worker)@operations.Run#4",
		"ObserveOperationCleanup(worker, err)@operations.Run#4",
		"return response, err@operations.Run#4",
	},
	"shared/operation_execution.go#markOperationCleanupFailed": {
		"if guard, ok := ctx.Value(operationTerminalGuardKey{}).(*operationTerminalGuard); ok { guard.cleanupFailed = true }",
	},
	"shared/operation_execution.go#operationTerminalGuard.MarkError": {
		"if g.cleanupFailed { return nil }",
		"return g.Repo.MarkError(ctx, id, st)",
	},
	"shared/operation_rollback.go#ObserveOperationCleanup": {
		"if OperationCleanupFailed(err) { markOperationCleanupFailed(ctx) }",
	},
	"shared/operation_rollback.go#RollbackOperationAttempt": {
		"cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)",
		"confirmed := false",
		"if !confirmed { markOperationCleanupFailed(ctx) }@defer/immediate",
		"if err := writer.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed { return operationCleanupFailure{cause: errors.Join(cause, err)} }",
		"confirmed = true",
		"return cause",
	},
	"pg/sa_key_issue_writer.go#SAKeyIssueWriter.open": {
		"if err = shared.RollbackOperationAttempt(ctx, snapshot, err); err != nil { return nil, err }",
		"err = shared.RollbackOperationAttempt(ctx, tx, err)@defer/immediate/+prepared==nil",
	},
	"pg/prepared_write.go#executePreparedAttempts": {
		"return runPreparedAttempts(ctx, open, action, true)",
	},
	"pg/prepared_write.go#runPreparedAttempts": {
		"tx, err := open(attemptCtx)@for/immediate",
		"return preparedEntryFailure(err, tx.Rollback(cleanup))@for/immediate/+err!=nil/+!preparedNil(tx)",
		"if committed { return }@for/immediate/defer/immediate",
		"cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)@for/immediate/defer/immediate",
		"err = preparedEntryFailure(err, tx.Rollback(cleanup))@for/immediate/defer/immediate",
		"shared.ObserveOperationCleanup(attemptCtx, err)@for/immediate/defer/immediate",
		"if err = action(attemptCtx, tx); err != nil { return err }@for/immediate",
		"if !commit { return nil }@for/immediate",
		"commitStarted = true@for/immediate",
		"if err = tx.Commit(attemptCtx); err != nil { return err }@for/immediate",
		"committed = true@for/immediate",
		"if !preparedRetryable(last, commitStarted) { return last }@for",
	},
	"pg/prepared_write.go#preparedEntryFailure": {
		"if cleanup == nil || cleanup == pgx.ErrTxClosed { return cause }",
		"return &preparedCleanupFailure{cause, cleanup}",
	},
	"pg/prepared_write.go#preparedRetryable": {
		"if preparedCleanupFailed(err) { return false }",
		"if commitStarted { return knownAbort }",
	},
	"api/access_binding/delete.go#DeleteAccessBindingUseCase.deleteOnce": {
		operationInventoryRollbackOnExit,
	},
	"api/grant_delegation/revoke.go#RevokeGrantDelegationUseCase.revokeOnce": {
		operationInventoryRollbackOnExit,
	},
	"api/grant_delegation/revoke_staged.go#RevokeGrantDelegationUseCase.stagedRevokeOnce": {
		operationInventoryRollbackOnExit,
		"d, err := applyStagedRevoke(ctx, w, id, by, actor)",
		"if err != nil { return domain.GrantDelegation{}, err }",
		"if err = w.Commit(ctx); err != nil { return domain.GrantDelegation{}, err }",
	},
	"api/grant_delegation/writer.go#delegationWriteOnce": {
		operationInventoryRollbackOnExit,
	},
	"pg/installation_authority_writer.go#runInstallationTx": {
		"if err = fn(tx); err != nil { return err }",
		"return tx.Commit(ctx)",
	},
	"pg/installation_authority_writer.go#runFullInstallationTx": {
		// Checked through its bound executor and its callback in the catalog writers.
		"return authorityprotocol.OpenParticipant(ctx, pool, kind)@executePreparedAttempts#2",
	},
	"api/access_binding/create.go#CreateAccessBindingUseCase.doCreate": {
		"created, err := u.writeCreatedBinding(ctx, w, b, actor, false)",
		"err = shared.RecordOperationEffect(ctx, w)",
	},
	"pg/binding_withdrawal.go#BindingStageParticipant.withdrawBindingOnce": {
		"if err = guardExpiryAttempt(ctx, w.tx, id); err != nil { return domain.AccessBinding{}, err }@+kind==kaname.BindingWithdrawalExpiry",
	},
	"api/cluster/grant_admin.go#runAdminOperation": {
		"grant, err := apply(ctx, tx)@body",
		"_, err = runner.RunAdminDecision(ctx, intent, body)@+ok",
		"return result, err@+ok",
		"if _, err := body(ctx, tx); err != nil { return adminOperationResult{}, err }",
		`if err := tx.Commit(ctx); err != nil { return result, fmt.Errorf("commit: %w", err) }`,
	},
	"api/internal_iam/force_logout.go#Handler.commitOwnForceLogout": {
		"if err := record(commitCtx, w); err != nil { return 0, refusalAt(ownStepReceipt, commitCtx, err) }",
		"if err := w.Commit(commitCtx); err != nil { return ended, refusalAt(ownStepCommit, commitCtx, err) }",
	},
	"api/module/apply.go#ApplyUseCase.applyOperation": {
		"if err != nil && (reply == nil || shared.ConfirmOperationResult(ctx, meta, reply) != nil) { return nil, nil, err }",
	},
	"api/module/catalog_publication.go#PublicationUseCase.applyOperation": {
		"if reply != nil && shared.ConfirmOperationResult(ctx, metadata, reply) == nil { return candidate, reply, nil }@+err!=nil",
	},
	"modulecatalog/apply.go#Applier.apply": {
		"if record == nil || rep.Revision.Outcome.Refused() { return nil }@a.tx.RunInWriteTx#2",
		"tx, err := catalogOperationTx(w)@a.tx.RunInWriteTx#2",
		"return record(ctx, tx, rep)@a.tx.RunInWriteTx#2",
	},
	"modulecatalog/catalog_publication.go#ApplyCatalogPublicationWithOperationResult": {
		"if plan.Revision.Outcome == RevisionRepeat { model = plan.Model } else { if plan.StateToken != expectedState { return ErrStateMoved } model, err = plan.applyLocked(ctx, writer, who, document) if err != nil { return err } }@tx.RunInCatalogPublicationTx#2",
		"if record == nil { return nil }@tx.RunInCatalogPublicationTx#2",
		"tx, err := catalogOperationTx(writer)@tx.RunInCatalogPublicationTx#2",
		"return record(ctx, tx, model)@tx.RunInCatalogPublicationTx#2",
	},
	"pg/operation_execution.go#operationExecution.RecordEffect": {
		"tx := operationEffectTransaction(target)",
		"if tx == nil { return kaname.ErrSourceUnconfirmed }",
		"if !recorded { return kaname.ErrSourceUnconfirmed }@+tx.Conn().Config().User!=e.owner.pool.Config().ConnConfig.User",
		"if !recorded { return kaname.ErrSourceUnconfirmed }",
	},
	"pg/operation_revocation.go#SessionRevocationsAdapter.commitCutoff": {
		"committing := false",
		"if !committing && rollbackRevocation(ctx, tx) != nil { metadata, response, resultErr = nil, nil, sessionrev.ErrRevocationUnconfirmed }@defer/immediate",
		"if err = e.checkRevocation(ctx, tx, proof, false); err != nil { return nil, nil, err }",
		`err = shared.RecordOperationResult(ctx, tx, meta, reply)@+proof.JTI==""/+err==nil`,
		`if err == nil && changed.RowsAffected() != 1 { err = kaname.ErrSourceUnconfirmed }@-proof.JTI==""`,
		"if err != nil { return nil, nil, err }",
		"committing = true",
		"err = tx.Commit(ctx)",
		`return confirmRevocation(ctx, meta, reply, err)@+err!=nil/+proof.JTI==""`,
		"if revocationCommitRolledBack(err) { return nil, nil, revocationCommitRefusal(err) }@+err!=nil",
		"check, readErr := s.pool.Begin(ctx)@+err!=nil",
		"if readErr != nil { return nil, nil, sessionrev.ErrRevocationUnconfirmed }@+err!=nil",
		"readErr = e.checkRevocation(ctx, check, proof, true)@+err!=nil",
		"if rollbackRevocation(ctx, check) != nil || readErr != nil { return nil, nil, sessionrev.ErrRevocationUnconfirmed }@+err!=nil",
		"return meta, reply, nil",
	},
	"pg/operation_revocation.go#SessionRevocationsAdapter.commitJTI": {
		"committing := false",
		"if !committing && rollbackRevocation(ctx, tx) != nil { metadata, response, resultErr = nil, nil, sessionrev.ErrRevocationUnconfirmed }@defer/immediate",
		"second := !proof.Cutoff.IsZero()",
		"if err = e.checkRevocation(ctx, tx, proof, second); err != nil { return nil, nil, err }",
		"if tag.RowsAffected() != 1 { return nil, nil, kaname.ErrSourceUnconfirmed }@+second",
		"err = shared.RecordOperationResult(ctx, tx, meta, reply)",
		"committing = true",
		"err = tx.Commit(ctx)",
		"return confirmRevocation(ctx, meta, reply, err)@+err!=nil",
	},
	"pg/operation_revocation.go#rollbackRevocation": {
		"cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)",
		"return tx.Rollback(cleanup)",
	},
	"pg/operation_revocation.go#SessionRevocationsAdapter.ExecuteRevocation": {
		"if !ok || e.id != id || s.pool != e.owner.pool { return nil, nil, kaname.ErrSourceUnconfirmed }",
		"meta, reply, err := s.commitCutoff(ctx, e, proof, *marker)@+marker!=nil",
		"if err != nil || rev == nil { return meta, reply, err }@+marker!=nil",
		"meta, reply, err := s.commitJTI(ctx, e, proof, *rev)",
		"if marker != nil && err != nil && !errors.Is(err, sessionrev.ErrRevocationUnconfirmed) { return nil, nil, status.Error(status.Code(shared.MapRepoErr(err)), partialRevocationMessage) }",
		"return meta, reply, err",
	},
	"pg/operation_revocation.go#confirmRevocation": {
		"if revocationCommitRolledBack(cause) { return nil, nil, revocationCommitRefusal(cause) }",
		"if shared.ConfirmOperationResult(ctx, meta, reply) != nil { return nil, nil, sessionrev.ErrRevocationUnconfirmed }",
		"return meta, reply, nil",
	},
	"pg/operation_revocation.go#revocationCommitRolledBack": {
		"_, rejected := operationStatementError(err)",
		"return rejected || errors.Is(err, pgx.ErrTxCommitRollback)",
	},
	"pg/operation_recovery.go#operationStatementError": {
		"if !errors.As(err, &db) || db == nil { return nil, false }",
		"severity := db.SeverityUnlocalized",
		`if severity == "" { severity = db.Severity }`,
		`return db, severity == "ERROR"`,
	},
	"pg/operation_revocation.go#revocationCommitRefusal": {
		`if pgfault.Classify(err).Class == pgfault.SerializationConflict { return mapErr(err, "", "") }`,
		"return err",
	},
	"api/session_revocations/revoke.go#RevokeUseCase.Execute": {
		"current, stop, err := shared.StartOperation(ctx, uc.opsRepo, op.ID)@+protected",
		"meta, resp, err := writer.ExecuteRevocation(current, op.ID, marker, rev, revokedBy)@+protected",
		"if errors.Is(err, ErrRevocationUnconfirmed) { return nil, status.Error(codes.Unavailable, shared.UnavailableMessage) }@+protected",
		"terminal, cancel := context.WithTimeout(context.WithoutCancel(current), 5*time.Second)@+protected/+err!=nil",
		"return nil, uc.failOperation(terminal, op.ID, err)@+protected/+err!=nil",
	},
	"api/sa_keys/usecases.go#IssueSAKeyUseCase.commitMapping": {
		"saved, cause := witness.Resolve(ctx, persisted, err)@+err!=nil",
		`if cause != nil { return domain.ServiceAccountOAuthClient{}, mapPGErrLogged(ctx, u.logger, "sa_keys.Issue.commit", cause) }@+err!=nil`,
	},
	"api/user_tokens/usecases.go#IssueUserTokenUseCase.commitMapping": {
		"saved, cause := witness.Resolve(ctx, persisted, err)@+err!=nil",
		`if cause != nil { return domain.UserOAuthClient{}, mapPGErrLogged(ctx, u.logger, "user_tokens.Issue.commit", cause) }@+err!=nil`,
	},
}

func operationInventoryFlowStatements(root ast.Node) []string {
	var statements []string
	ast.PreorderStack(root, nil, func(node ast.Node, parents []ast.Node) bool {
		switch node.(type) {
		case *ast.AssignStmt, *ast.ExprStmt, *ast.IfStmt, *ast.ReturnStmt:
			var formatted bytes.Buffer
			if err := format.Node(&formatted, token.NewFileSet(), node); err != nil {
				panic(err)
			}
			statements = append(statements, strings.Join(strings.Fields(formatted.String()), " ")+operationInventoryControlPath(node, parents))
		}
		return true
	})
	return statements
}
