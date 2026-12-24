// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (p *CRUDWriters) openFullProjectCreation(ctx context.Context, target domain.Project, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if p == nil || p.runner == nil || p.runner.repo == nil || p.facts == nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if actor != grantpolicy.Actor(ctx) || actor.Validate() != nil || !nativeQuestionToken(string(actor.ID)) ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return nil, iamerr.ErrUnauthenticated
	}
	target.Labels, target.AccessLabels = maps.Clone(target.Labels), maps.Clone(target.AccessLabels)
	if !nativeQuestionToken(string(target.ID)) || !nativeQuestionToken(string(target.AccountID)) || target.Validate() != nil {
		return nil, iamerr.ErrInvalidArg
	}
	input, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	intent := crudIntent{Kind: "crud", Command: "project.create", Actor: subjectPolicyKey(actor), Input: input}
	budget := preparedAdministrativeReadBudget(ctx)
	mapSourceError := projectCreationSourceError
	if len(target.AccessLabels) != 0 {
		mapSourceError = projectCreationFullProtectedError
	}
	// Rediscover changed preclock sources in a new attempt using the same
	// request budget. Each failed attempt must finish rollback first.
	var last error
	for attempt := 0; attempt < authorityEntryLimit(ctx); attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		writer, err := p.openFullProjectCreationAttempt(ctx, target, actor, intent, budget)
		if err == nil {
			return writer, nil
		}
		last = err
		var cleanup interface{ PreparedCleanupFailed() bool }
		if preparedSingleEntry(ctx) || (errors.As(err, &cleanup) && cleanup.PreparedCleanupFailed()) {
			return nil, mapSourceError(err)
		}
		var pgErr *pgconn.PgError
		classificationChanged := errors.Is(err, kaname.ErrAuthorityClassificationChanged) ||
			(errors.As(err, &pgErr) && (pgErr.Code == "P1034" || (len(target.AccessLabels) != 0 && pgErr.Code == "55P03")))
		if !classificationChanged {
			return nil, mapSourceError(err)
		}
	}
	return nil, mapSourceError(errors.Join(kaname.ErrSourceUnconfirmed, last))
}

func (p *CRUDWriters) openFullProjectCreationAttempt(ctx context.Context, target domain.Project, actor domain.Subject,
	intent crudIntent, budget *relverdict.AdministrativeReadBudget,
) (kaname.SemanticAuthorityWriter, error) {
	lease, err := p.runner.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			lease.Release()
		}
	}()
	life, err := newResourceAttemptLifetime(lease.Conn(), p.runner.bundle)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !transferred {
			life.close()
		}
	}()
	snapshot, err := lease.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	stage, grants, err := p.stageFullProjectCreation(ctx, snapshot, life, intent, target, actor, budget)
	if cleanup := policyRollback(ctx, snapshot); cleanup != nil {
		return nil, preparedEntryFailure(err, cleanup)
	}
	if err != nil {
		return nil, err
	}

	tx, err := lease.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	writer, err := p.prepareFullProjectCreation(ctx, tx, life, stage, grants, budget)
	if err == nil {
		err = prepareOperationCreation(ctx, tx, budget)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, preparedEntryFailure(err, policyRollback(ctx, tx))
	}
	writer.tx = &policyLeaseTx{Tx: tx, conn: lease}
	transferred = true
	return writer, nil
}

func (p *CRUDWriters) stageFullProjectCreation(ctx context.Context, tx pgx.Tx, life *resourceAttemptLifetime, intent crudIntent,
	target domain.Project, actor domain.Subject, budget *relverdict.AdministrativeReadBudget,
) (*crudStage, *projectCreationGrant, error) {
	stage, err := p.captureCRUDCommand(ctx, tx, intent, budget)
	if err != nil {
		return nil, nil, fmt.Errorf("capture FULL Project.Create command: %w", err)
	}
	if stage.capture.Plan.Mode != kaname.AuthorityFenceGlobal || stage.capture.NativeType != "account" ||
		stage.capture.NativeID != string(target.AccountID) {
		return nil, nil, fmt.Errorf("FULL Project.Create capture scope differs: %w", kaname.ErrSourceUnconfirmed)
	}
	// The grant plan authorizes the method as well as the inherited grants.
	// Capture the editor question there with the other OLD policy sources.
	if err := stage.questions.add(actor, "editor", stage.capture.NativeType, stage.capture.NativeID); err != nil {
		return nil, nil, err
	}
	grants, err := captureProjectCreationGrant(ctx, p.runner.repo, tx, life, target, actor, budget, stage.questions)
	if err != nil {
		return nil, nil, err
	}
	fence := grants.plan.intent(life.bundle)
	if fence.Kind != kaname.AuthorityResource || fence.Plan.Mode != stage.capture.Plan.Mode ||
		!slices.Equal(fence.Owners, stage.capture.Owners) || grants.plan.native == nil || grants.plan.producers == nil {
		return nil, nil, fmt.Errorf("FULL Project.Create issuer fence differs: %w", kaname.ErrSourceUnconfirmed)
	}
	return stage, grants, ctx.Err()
}

func (p *CRUDWriters) prepareFullProjectCreation(ctx context.Context, tx pgx.Tx, life *resourceAttemptLifetime, stage *crudStage,
	grants *projectCreationGrant, budget *relverdict.AdministrativeReadBudget,
) (*preparedCRUDWriter, error) {
	plan := grants.plan
	payload, err := json.Marshal(struct {
		ABI          int             `json:"abi"`
		Intent       json.RawMessage `json:"intent"`
		Capture      crudCapture     `json:"crud_capture"`
		NativeEpochs json.RawMessage `json:"native_epochs"`
	}{2, stage.encodedIntent, stage.capture, plan.epochs})
	if err != nil {
		return nil, err
	}
	write, err := p.runner.enterResource(ctx, tx, life, resourceFenceFootprint{sourceWrite: true, plan: stage.capture.Plan, owners: stage.capture.Owners})
	if err != nil {
		return nil, err
	}
	// The global entry excludes authority changes. Confirm OLD before
	// prewait can create the new project's write epochs.
	if err := grants.confirmPopulation(ctx, write); err != nil {
		return nil, fmt.Errorf("confirm FULL Project.Create population: %w", err)
	}
	proposal := &resourceDecisionProposal{intent: stage.encodedIntent, payload: payload, lifetime: life}
	if err := proposal.prewait(ctx, write, budget); err != nil {
		return nil, fmt.Errorf("prepare FULL Project.Create: %w", err)
	}
	projections, err := grants.recheck(ctx, write)
	if err != nil {
		return nil, err
	}
	if err := proposal.finalize(ctx, write, life, budget); err != nil {
		return nil, fmt.Errorf("finalize FULL Project.Create: %w", err)
	}
	if err := plan.producers.bind(write, life.bundle, budget); err != nil {
		return nil, err
	}
	write.policyGuards = maps.Clone(plan.guards)
	write.nativeRead = &protectedNativeRead{boundary: plan.native, global: true, budget: budget}
	// The method and the complete effect use the same held OLD and decision.
	write.startAuthorityWindow(grants.held.actor)
	semantic := newSemanticAuthorityWriter(write, life.bundle)
	issuer := &plannedSemanticWriteTx{semanticAuthorityWriteTx: semantic, actor: grants.held.actor, nativeDeclared: true}
	if err := projectCreationMethod(ctx, issuer, grants.scopes[0], budget); err != nil {
		return nil, projectCreationSourceCause("check FULL Project.Create method", err)
	}
	if err := grants.authorize(ctx, issuer, projections); err != nil {
		return nil, err
	}
	if err := write.commandWindow.seal(write, grants.held.actor); err != nil {
		return nil, projectCreationSourceError(err)
	}
	return newPreparedCRUDWriter(ctx, semantic, life, stage.encodedIntent)
}

func (w *preparedCRUDWriter) insertProtectedProject(ctx context.Context, target domain.Project) (domain.Project, error) {
	var empty domain.Project
	if w == nil || !w.lifetime.valid(w.authorityWriteTx, w.bundle) {
		return empty, projectCreationSourceError(kaname.ErrSourceUnconfirmed)
	}
	input, err := json.Marshal(target)
	if err != nil {
		return empty, err
	}
	budget := w.producerBudget
	if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return empty, projectCreationSourceError(err)
	}
	var result struct {
		Project struct {
			ID           domain.ProjectID   `json:"id"`
			AccountID    domain.AccountID   `json:"account_id"`
			Name         domain.ProjectName `json:"name"`
			Description  domain.Description `json:"description"`
			Labels       domain.Labels      `json:"labels"`
			AccessLabels domain.Labels      `json:"access_labels"`
			CreatedAt    time.Time          `json:"created_at"`
		} `json:"project"`
		DecisionAt time.Time `json:"decision_at"`
		Rows       int       `json:"rows"`
		Reads      int       `json:"reads"`
	}
	const query = `SELECT kaname.authority_project_create_protected_insert_v1($1::jsonb,$2,$3)`
	if err = w.tx.QueryRow(ctx, query, input, budget.RemainingRows(), budget.RemainingReads()).Scan(&result); err != nil {
		protectedErr := projectCreationFullProtectedError(err)
		if errors.Is(protectedErr, iamerr.ErrPermissionDenied) || errors.Is(protectedErr, iamerr.ErrUnavailable) {
			return empty, protectedErr
		}
		hint := string(target.Name)
		if pgfault.Classify(err).Class == pgfault.ForeignKey {
			hint = string(target.AccountID)
		}
		return empty, mapErr(err, "", hint)
	}
	if err = chargeNativePolicyBudget(budget, result.Rows, result.Reads); err != nil {
		return empty, projectCreationSourceError(err)
	}
	row := result.Project
	if result.Rows < 1 || result.Reads < 1 || !result.DecisionAt.Equal(w.lifetime.at) ||
		!row.CreatedAt.Equal(w.transactionAt) || row.ID != target.ID || row.AccountID != target.AccountID ||
		row.Name != target.Name || row.Description != target.Description || row.Labels == nil ||
		!maps.Equal(row.Labels, target.Labels) || !maps.Equal(row.AccessLabels, target.AccessLabels) {
		return empty, projectCreationSourceError(kaname.ErrSourceUnconfirmed)
	}
	return domain.Project{
		ID: row.ID, AccountID: row.AccountID, Name: row.Name, Description: row.Description,
		Labels: row.Labels, AccessLabels: row.AccessLabels, CreatedAt: row.CreatedAt,
	}, ctx.Err()
}

func projectCreationFullProtectedError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501":
			if pgErr.ConstraintName == "operation_creation_login" || pgErr.ConstraintName == "operation_standing_login" {
				return iamerr.ErrPermissionDenied
			}
			if pgErr.ConstraintName == "project_create_apply" {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Apply access label authority denied")
			}
			return errors.Join(iamerr.ErrUnavailable, err)
		case "42883", "54000", "55P03", "P1036":
			return errors.Join(iamerr.ErrUnavailable, err)
		}
	}
	return projectCreationSourceError(err)
}

func projectCreationMethod(ctx context.Context, w *plannedSemanticWriteTx, account domain.ScopeAnchor, budget *relverdict.AdministrativeReadBudget) error {
	if account.Type != "account" {
		return kaname.ErrSourceUnconfirmed
	}
	if err := w.requireActiveEffect(ctx, domain.AccountID(account.ID), budget); err != nil {
		return err
	}
	cost, err := w.AdmitSourceActor(ctx, w.actor)
	if err := chargeNativePolicyBudget(budget, cost.Rows, cost.Reads); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	allowed, err := w.SemanticRelationChecker().Check(ctx, subjectPolicyKey(w.actor), "editor", "account:"+account.ID)
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.Wrapf(iamerr.ErrPermissionDenied, "CRUD authority denied")
	}
	return nil
}

func projectCreationSourceError(err error) error {
	if errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) ||
		errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	return err
}
