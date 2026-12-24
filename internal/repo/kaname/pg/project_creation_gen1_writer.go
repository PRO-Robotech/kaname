// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type enrolledProjectCreation struct{ login *RolePolicyWriters }

type projectCreationAttempt struct {
	*policyLeaseTx
	grants *projectCreationGrant
}

func (a *projectCreationAttempt) Commit(ctx context.Context) error {
	a.grants.held.source.lifetime.close()
	return a.policyLeaseTx.Commit(ctx)
}

func (a *projectCreationAttempt) Rollback(ctx context.Context) error {
	a.grants.held.source.lifetime.close()
	return a.policyLeaseTx.Rollback(ctx)
}

func (p *enrolledProjectCreation) CreateProject(ctx context.Context, target domain.Project, actor domain.Subject) (domain.Project, error) {
	if p == nil || p.login == nil || p.login.policy == nil ||
		p.login.policy.repo == nil || p.login.policy.repo.master == nil || p.login.runtimeOID == 0 {
		return domain.Project{}, iamerr.ErrUnavailable
	}
	if actor != grantpolicy.Actor(ctx) || actor.Validate() != nil || !nativeQuestionToken(string(actor.ID)) ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return domain.Project{}, iamerr.ErrUnauthenticated
	}
	if !nativeQuestionToken(string(target.ID)) || !nativeQuestionToken(string(target.AccountID)) || target.Validate() != nil {
		return domain.Project{}, iamerr.ErrInvalidArg
	}
	target.Labels = maps.Clone(target.Labels)
	target.AccessLabels = maps.Clone(target.AccessLabels)
	auditID := newAuditEventID()
	var created domain.Project
	err := executePreparedAttempts(ctx, func(ctx context.Context) (*projectCreationAttempt, error) {
		return p.open(ctx, target, actor)
	}, func(ctx context.Context, attempt *projectCreationAttempt) error {
		var err error
		created, err = p.apply(ctx, attempt, target, actor, auditID)
		return err
	})
	if err != nil {
		return domain.Project{}, projectCreationGen1Error(err, target)
	}
	return created, nil
}

func (p *enrolledProjectCreation) open(ctx context.Context, target domain.Project, actor domain.Subject) (*projectCreationAttempt, error) {
	policy := p.login.policy
	conn, err := policy.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	life, err := newResourceAttemptLifetime(conn.Conn(), policy.bundle)
	if err != nil {
		conn.Release()
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			life.close()
			conn.Release()
		}
	}()
	questions := newNativePolicyQuestions()
	if err := questions.add(actor, "editor", "account", string(target.AccountID)); err != nil {
		return nil, err
	}
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	grants, err := captureProjectCreationGrant(ctx, policy.repo, snapshot, life, target, actor, preparedAdministrativeReadBudget(ctx), questions)
	if cleanup := policyRollback(ctx, snapshot); cleanup != nil {
		return nil, preparedEntryFailure(err, cleanup)
	}
	if err != nil {
		return nil, err
	}
	if grants.plan.native == nil || grants.plan.producers == nil || !grants.plan.global || grants.plan.population == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	transferred = true
	return &projectCreationAttempt{policyLeaseTx: &policyLeaseTx{Tx: tx, conn: conn}, grants: grants}, nil
}

func (p *enrolledProjectCreation) apply(ctx context.Context, attempt *projectCreationAttempt, target domain.Project,
	actor domain.Subject, auditID string,
) (domain.Project, error) {
	var empty domain.Project
	grants := attempt.grants
	source, plan := grants.held.source, grants.plan
	life, budget := source.lifetime, source.budget
	if actor != grants.held.actor || plan.request.actor != actor || target.AccountID != domain.AccountID(grants.scopes[0].ID) ||
		plan.nativeBudget != budget || !source.sealed || life.conn != attempt.Conn() || life.bundle != p.login.policy.bundle {
		return empty, kaname.ErrSourceUnconfirmed
	}
	write, err := p.prewait(ctx, attempt.Tx, grants, target, actor, auditID)
	if err != nil {
		return empty, fmt.Errorf("prepare signed Project.Create: %w", err)
	}
	if err := life.prepare(write); err != nil {
		return empty, err
	}
	projections, err := grants.recheck(ctx, write)
	if err != nil {
		return empty, err
	}
	// The signed prewait owns the physical write and policy relation locks.
	// The normal protector seals the same OLD population and sets the final clock.
	if err := p.login.policy.protectPolicyPlan(ctx, write, plan); err != nil {
		return empty, fmt.Errorf("protect signed Project.Create policy: %w", err)
	}
	if err := life.bind(write); err != nil {
		return empty, err
	}
	semantic := newSemanticAuthorityWriter(write, life.bundle)
	issuer := &plannedSemanticWriteTx{semanticAuthorityWriteTx: semantic, actor: actor, nativeDeclared: true}
	if err := projectCreationMethod(ctx, issuer, grants.scopes[0], budget); err != nil {
		return empty, projectCreationSourceCause("check signed Project.Create method", err)
	}
	if err := grants.authorize(ctx, issuer, projections); err != nil {
		return empty, err
	}

	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return empty, err
	}
	var applied struct {
		Project     projectCreationRow `json:"project"`
		DecisionAt  time.Time          `json:"decision_at"`
		Rows, Reads int
	}
	if err := prepareOperationCreation(ctx, write.tx, budget); err != nil {
		return empty, err
	}
	const query = `SELECT kaname.authority_project_create_gen1_apply_v1($1,$2,$3,$4::oid,$5)`
	if err := write.tx.QueryRow(ctx, query, life.at, budget.RemainingRows(), budget.RemainingReads(),
		p.login.runtimeOID, p.login.runtimeName).Scan(&applied); err != nil {
		return empty, fmt.Errorf("apply signed Project.Create: %w", err)
	}
	project := applied.Project
	if !applied.DecisionAt.Equal(life.at) || !project.CreatedAt.Equal(life.at) || project.ID != target.ID ||
		project.AccountID != target.AccountID || project.Name != target.Name || project.Description != target.Description ||
		project.Labels == nil || !maps.Equal(project.Labels, target.Labels) ||
		project.AccessLabels == nil || !maps.Equal(project.AccessLabels, target.AccessLabels) ||
		applied.Rows < 16 || applied.Reads < 20 ||
		(len(target.AccessLabels) == 0 && (applied.Rows != 16 || applied.Reads != 20)) ||
		(len(target.AccessLabels) != 0 && (applied.Rows == 16 || applied.Reads == 20)) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, applied.Rows, applied.Reads); err != nil {
		return empty, err
	}
	return domain.Project{ID: project.ID, AccountID: project.AccountID, Name: project.Name, Description: project.Description,
		Labels: project.Labels, AccessLabels: project.AccessLabels, CreatedAt: project.CreatedAt}, ctx.Err()
}

type projectCreationRow struct {
	ID           domain.ProjectID   `json:"id"`
	AccountID    domain.AccountID   `json:"account_id"`
	Name         domain.ProjectName `json:"name"`
	Description  domain.Description `json:"description"`
	Labels       domain.Labels      `json:"labels"`
	AccessLabels domain.Labels      `json:"access_labels,omitempty"`
	CreatedAt    time.Time          `json:"created_at,omitzero"`
}

func (p *enrolledProjectCreation) prewait(ctx context.Context, tx pgx.Tx, grants *projectCreationGrant,
	target domain.Project, actor domain.Subject, auditID string,
) (*authorityWriteTx, error) {
	labels := target.Labels
	if labels == nil {
		labels = domain.Labels{}
	}
	request, err := json.Marshal(projectCreationRow{
		ID: target.ID, AccountID: target.AccountID, Name: target.Name, Description: target.Description,
		Labels: labels, AccessLabels: target.AccessLabels,
	})
	if err != nil {
		return nil, err
	}
	population, err := grants.plan.population.json()
	if err != nil {
		return nil, err
	}
	identity := grants.held.source.lifetime.bundle.Identity()
	budget := grants.held.source.budget
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	var prepared struct {
		EntryAt     time.Time `json:"entry_at"`
		Rows, Reads int
	}
	const query = `SELECT kaname.authority_project_create_gen1_prepare_v1(
		$1::jsonb,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11::oid,$12)`
	if err := tx.QueryRow(ctx, query, request, actor.Type, actor.ID, auditID, identity.ModelID, identity.CatalogID,
		identity.ProjectorVersion, population, budget.RemainingRows(), budget.RemainingReads(),
		p.login.runtimeOID, p.login.runtimeName).Scan(&prepared); err != nil {
		return nil, err
	}
	if prepared.EntryAt.IsZero() || prepared.Rows < 16 || prepared.Reads < 40 ||
		(len(target.AccessLabels) == 0 && prepared.Rows != 16) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, prepared.Rows, prepared.Reads); err != nil {
		return nil, err
	}
	return &authorityWriteTx{population: grants.plan.population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: prepared.EntryAt.UTC()}}, nil
}

func projectCreationGen1Error(err error, target domain.Project) error {
	var db *pgconn.PgError
	if errors.As(err, &db) {
		switch db.Code {
		case "23505":
			return mapErr(err, "", string(target.Name))
		case "23503":
			return mapErr(err, "", string(target.AccountID))
		case "42501", "54000", "P1036":
			if db.Code == "42501" && (db.ConstraintName == "operation_creation_login" || db.ConstraintName == "operation_standing_login") {
				return iamerr.ErrPermissionDenied
			}
			if db.Code == "42501" && db.ConstraintName == "project_create_apply" {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Apply access label authority denied")
			}
			return errors.Join(iamerr.ErrUnavailable, err)
		}
	}
	return projectCreationSourceError(err)
}

var _ kaname.ProjectCreationWriter = (*enrolledProjectCreation)(nil)
