// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Семь команд имеют общий private Resource manifest, но отдельные typed входы.
// Конструктор не активирует identity и не открывает raw fallback.
var errCRUDAttemptCleanup = errors.New("CRUD attempt cleanup failed")

type CRUDWriters struct {
	accountLogin *RolePolicyWriters
	runner       *ResourceDecisionRunner
	facts        *catalog.Facts
}

func NewCRUDWriters(ctx context.Context, repo *Repository, bundle *granteffect.Bundle) (*CRUDWriters, error) {
	if repo == nil || !repo.fullContractMatches(bundle) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := repo.ValidateFullAuthorityBundle(ctx, bundle); err != nil {
		return nil, err
	}
	var ready bool
	if err := repo.master.QueryRow(ctx, `SELECT kaname.authority_crud_storage_v3()`).Scan(&ready); err != nil {
		return nil, err
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	var halves catalog.Halves
	if err := json.Unmarshal(bundle.CanonicalCatalog(), &halves); err != nil {
		return nil, err
	}
	facts, err := catalog.NewFacts(halves)
	if err != nil {
		return nil, err
	}
	return &CRUDWriters{runner: &ResourceDecisionRunner{repo: repo, bundle: bundle, facts: facts}, facts: facts}, nil
}
func (p *CRUDWriters) AccountCreateWriter(ctx context.Context, r kaname.AccountCreateAuthority, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if a != grantpolicy.Actor(ctx) {
		return nil, iamerr.ErrUnauthenticated
	}
	if !r.HasIssuedIDOrigin() {
		return nil, iamerr.ErrPermissionDenied
	}
	if len(r.Account.AccessLabels) == 0 {
		return p.openCRUD(ctx, "account.create", r, a)
	}
	r.Account.Labels, r.Account.AccessLabels = maps.Clone(r.Account.Labels), maps.Clone(r.Account.AccessLabels)
	if r.Account.Validate() != nil {
		return nil, iamerr.ErrInvalidArg
	}
	writer, err := p.openCRUD(ctx, "account.create", r, a)
	return writer, accountCreationAttemptError(ctx, err, r.Account)
}
func (p *CRUDWriters) AccountDeleteWriter(ctx context.Context, id domain.AccountID, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.openCRUD(ctx, "account.delete", id, a)
}
func (p *CRUDWriters) ProjectCreateWriter(ctx context.Context, r domain.Project, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.openFullProjectCreation(ctx, r, a)
}
func (p *CRUDWriters) ProjectDeleteWriter(ctx context.Context, id domain.ProjectID, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.openCRUD(ctx, "project.delete", id, a)
}
func (p *CRUDWriters) ServiceAccountCreateWriter(ctx context.Context, r domain.ServiceAccount, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.openCRUD(ctx, "service_account.create", r, a)
}
func (p *CRUDWriters) ServiceAccountDeleteWriter(ctx context.Context, id domain.ServiceAccountID, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.openCRUD(ctx, "service_account.delete", id, a)
}
func (p *CRUDWriters) RoleDeleteWriter(ctx context.Context, id domain.RoleID, a domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.openCRUD(ctx, "role.delete", id, a)
}

var _ kaname.CRUDWriterFactory = (*CRUDWriters)(nil)

type crudIntent struct {
	Kind    string          `json:"kind"`
	Command string          `json:"command"`
	Actor   string          `json:"actor"`
	Input   json.RawMessage `json:"input"`
}
type crudCapture struct {
	Plan         kaname.AuthorityFencePlan  `json:"plan"`
	Owners       []kaname.AuthorityOwnerRef `json:"owners"`
	Sources      json.RawMessage            `json:"sources"`
	NativeType   string                     `json:"native_type"`
	NativeID     string                     `json:"native_id"`
	LogicalRows  int                        `json:"logical_rows"`
	LogicalReads int                        `json:"logical_reads"`
}
type crudStage struct {
	account       *accountCreationReview
	capture       crudCapture
	intent        crudIntent
	encodedIntent json.RawMessage
	native        *nativeReadBoundary
	epochs        json.RawMessage
	questions     *nativePolicyQuestions
	systemRole    bool
}

func (stage *crudStage) envelope() ([]byte, error) {
	return json.Marshal(struct {
		ABI          int             `json:"abi"`
		Intent       json.RawMessage `json:"intent"`
		Capture      crudCapture     `json:"crud_capture"`
		NativeEpochs json.RawMessage `json:"native_epochs"`
	}{2, stage.encodedIntent, stage.capture, stage.epochs})
}

func (p *CRUDWriters) captureCRUDCommand(ctx context.Context, tx pgx.Tx, in crudIntent, budget *relverdict.AdministrativeReadBudget) (*crudStage, error) {
	encoded, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	stage := &crudStage{intent: in, encodedIntent: encoded, epochs: json.RawMessage("{}"), questions: newNativePolicyQuestions()}
	var captured []byte
	if p.accountLogin != nil {
		if in.Command != "account.create" {
			return nil, kaname.ErrInvalidAuthorityFencePlan
		}
		err = tx.QueryRow(ctx, `SELECT kaname.authority_account_create_capture_v1($1::jsonb,$2,$3,$4::oid,$5)`, encoded, budget.RemainingRows(), budget.RemainingReads(), p.accountLogin.runtimeOID, p.accountLogin.runtimeName).Scan(&captured)
	} else {
		err = tx.QueryRow(ctx, `SELECT kaname.authority_resource_crud_capture_v3($1::jsonb,$2,$3)`, encoded, budget.RemainingRows(), budget.RemainingReads()).Scan(&captured)
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(captured, &stage.capture); err != nil {
		return nil, err
	}
	if err = chargeNativePolicyBudget(budget, stage.capture.LogicalRows, stage.capture.LogicalReads); err != nil {
		return nil, err
	}
	authority := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityResource, Plan: stage.capture.Plan, Owners: stage.capture.Owners, Bundle: p.runner.bundle}
	if err = validateAuthorityIntent(authority); err != nil {
		return nil, err
	}
	return stage, nil
}

func (p *CRUDWriters) stageCRUD(ctx context.Context, tx pgx.Tx, in crudIntent, budget *relverdict.AdministrativeReadBudget, lifetime *resourceAttemptLifetime) (*crudStage, error) {
	stage, err := p.captureCRUDCommand(ctx, tx, in, budget)
	if err != nil {
		return nil, err
	}
	var actor domain.Subject
	// Actor уже прошёл Validate до SQL; разбираем точную типизированную форму.
	switch in.Command {
	case "account.create":
		var request kaname.AccountCreateAuthority
		if err = json.Unmarshal(in.Input, &request); err != nil {
			return nil, err
		}
		actor = domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(request.Account.OwnerUserID)}
		if subjectPolicyKey(actor) != in.Actor {
			return nil, kaname.ErrSourceUnconfirmed
		}
		if request.IDSource == "supplied" {
			err = stage.questions.add(actor, "system_admin", "cluster", domain.ClusterSingletonID)
		}
		if err == nil {
			stage.account, err = p.captureAccountCreation(ctx, tx, lifetime, request, actor, budget, stage.capture.Sources)
		}
		if err == nil && stage.account.plan != nil {
			if stage.capture.Plan.Mode != kaname.AuthorityFenceGlobal || !stage.account.plan.global {
				return nil, kaname.ErrSourceUnconfirmed
			}
			stage.native, stage.epochs = stage.account.plan.native, stage.account.plan.epochs
			return stage, nil
		}
	case "project.create":
		actor, err = crudActor(in.Actor)
		if err == nil {
			// Канонический RPC требует editor@account; project не имеет container create.
			err = stage.questions.add(actor, "editor", stage.capture.NativeType, stage.capture.NativeID)
		}
	case "service_account.create":
		actor, err = crudActor(in.Actor)
		if err != nil {
			return nil, err
		}
		grant, ok := p.facts.ContainerVerb("iam.serviceAccount", "create")
		if !ok || grant.ParentType != "account" || grant.Relation == "" {
			return nil, kaname.ErrSourceUnconfirmed
		}
		err = stage.questions.add(actor, grant.Relation, stage.capture.NativeType, stage.capture.NativeID)
	case "account.delete", "project.delete", "service_account.delete", "role.delete":
		actor, err = crudActor(in.Actor)
		if err != nil {
			return nil, err
		}
		err = stage.questions.add(actor, "v_delete", stage.capture.NativeType, stage.capture.NativeID)
	default:
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if err != nil {
		return nil, err
	}
	if in.Command == "role.delete" {
		var source struct {
			Primary struct {
				Row *struct {
					IsSystem *bool `json:"is_system"`
				} `json:"row"`
			} `json:"primary"`
		}
		if err = json.Unmarshal(stage.capture.Sources, &source); err != nil {
			return nil, err
		}
		if row := source.Primary.Row; row != nil {
			if row.IsSystem == nil {
				return nil, kaname.ErrSourceUnconfirmed
			}
			stage.systemRole = *row.IsSystem
		}
		if stage.systemRole {
			if err = stage.questions.add(actor, "system_admin", "cluster", domain.ClusterSingletonID); err != nil {
				return nil, err
			}
		}
	}
	keys := []string{"*", in.Actor}
	if len(stage.questions.roots) > 0 {
		stage.native, err = captureNativeReadBoundary(ctx, p.runner.bundle, stage.questions, nativePolicyReadSnapshot{tx}, &nativeReadBudget{shared: budget})
		if err != nil {
			return nil, err
		}
		if stage.native == nil || (stage.native.global() && stage.capture.Plan.Mode != kaname.AuthorityFenceGlobal) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		keys = append(keys, stage.native.guardKeys()...)
	}
	// Actor admission/marks и membership population имеют собственный epoch,
	// даже self-service Account.Create без native permission question.
	slices.Sort(keys)
	keys = slices.Compact(keys)
	if err = chargeNativePolicyBudget(budget, len(keys), 1); err != nil {
		return nil, err
	}
	if err = tx.QueryRow(ctx, `SELECT kaname.authority_policy_epoch_read($1::text[])`, keys).Scan(&stage.epochs); err != nil {
		return nil, err
	}
	return stage, ctx.Err()
}

func (p *CRUDWriters) openCRUD(ctx context.Context, command string, input any, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if p == nil || p.runner == nil || p.runner.repo == nil || p.facts == nil || actor.Validate() != nil || actor.ID == "*" || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	intent := crudIntent{Kind: "crud", Command: command, Actor: subjectPolicyKey(actor), Input: encoded}
	budget := preparedAdministrativeReadBudget(ctx)
	var last error
	for attempt := 0; attempt < authorityEntryLimit(ctx); attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		writer, attemptErr := p.openCRUDAttempt(ctx, intent, actor, budget)
		if attemptErr == nil {
			return writer, nil
		}
		last = attemptErr
		// Только подтверждённое изменение preclock source требует нового RR.
		// Native deny, body/commit и SQL deadlock здесь не маскируются retry.
		var pgerr *pgconn.PgError
		changed := errors.As(attemptErr, &pgerr) && pgerr.Code == "P1034"
		if command == "account.create" && errors.Is(attemptErr, kaname.ErrAuthorityClassificationChanged) {
			changed = true
		}
		if preparedSingleEntry(ctx) || errors.Is(attemptErr, errCRUDAttemptCleanup) || !changed {
			return nil, attemptErr
		}
	}
	return nil, errors.Join(kaname.ErrSourceUnconfirmed, last)
}

func (p *CRUDWriters) openCRUDAttempt(ctx context.Context, intent crudIntent, actor domain.Subject, budget *relverdict.AdministrativeReadBudget) (kaname.SemanticAuthorityWriter, error) {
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
	lifetime, err := newResourceAttemptLifetime(lease.Conn(), p.runner.bundle)
	if err != nil {
		return nil, err
	}
	snapshot, err := lease.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	stage, err := p.stageCRUD(ctx, snapshot, intent, budget, lifetime)
	if cleanup := policyRollback(ctx, snapshot); cleanup != nil {
		return nil, errors.Join(errCRUDAttemptCleanup, err, cleanup)
	}
	if err != nil {
		return nil, err
	}
	tx, err := lease.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	footprint := resourceFenceFootprint{sourceWrite: true, plan: stage.capture.Plan, owners: stage.capture.Owners}
	writer, err := p.runner.enterResource(ctx, tx, lifetime, footprint)
	var result kaname.SemanticAuthorityWriter
	if err == nil {
		payload, encodeErr := stage.envelope()
		err = encodeErr
		proposal := &resourceDecisionProposal{intent: stage.encodedIntent, payload: payload, lifetime: lifetime}
		if err == nil && stage.account != nil {
			err = stage.account.hold(ctx, writer)
		}
		if err == nil {
			err = proposal.prewait(ctx, writer, budget)
		}
		if err == nil {
			if stage.account != nil {
				err = stage.account.recheck(ctx, writer)
			}
		}
		if err == nil {
			err = proposal.finalize(ctx, writer, lifetime, budget)
		}
		if err == nil {
			var semantic *semanticAuthorityWriteTx
			semantic, err = stage.authorize(ctx, writer, p.runner.bundle, actor, budget)
			if err == nil {
				err = prepareOperationCreation(ctx, tx, budget)
				if err == nil {
					result, err = newPreparedCRUDWriter(ctx, semantic, lifetime, stage.encodedIntent)
				}
			}
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		lifetime.close()
		if cleanup := policyRollback(ctx, tx); cleanup != nil {
			return nil, errors.Join(errCRUDAttemptCleanup, err, cleanup)
		}
		return nil, err
	}
	writer.tx = &policyLeaseTx{Tx: tx, conn: lease}
	transferred = true
	return result, nil
}

func (stage *crudStage) authorize(ctx context.Context, writer *authorityWriteTx, bundle *granteffect.Bundle, actor domain.Subject, budget *relverdict.AdministrativeReadBudget) (*semanticAuthorityWriteTx, error) {
	var err error
	writer.producerBudget = budget
	if stage.native != nil {
		writer.nativeRead = &protectedNativeRead{boundary: stage.native, global: stage.capture.Plan.Mode == kaname.AuthorityFenceGlobal, budget: budget}
	}
	// Preserve the positive v_delete sources from OLD. Once the object is
	// gone, the post-image cannot supply the evidence for its own deletion.
	trackDelete := stage.intent.Command == "project.delete" || stage.intent.Command == "service_account.delete"
	if trackDelete {
		writer.startAuthorityWindow(actor)
	}
	semantic := newSemanticAuthorityWriter(writer, bundle)
	// Самообслуживание Account.Create не выдумывает native permission, но
	// всё равно повторяет канонический допуск typed actor после final wait.
	var actorCost kaname.SourceReadCost
	actorCost, err = semantic.AdmitSourceActor(ctx, actor)
	if budgetErr := chargeNativePolicyBudget(budget, actorCost.Rows, actorCost.Reads); budgetErr != nil {
		err = errors.Join(err, budgetErr)
	}
	if err == nil && stage.systemRole {
		// OLD уже перепроверен под оградой. Отказ по неизменяемости не открывает writer body.
		return semantic, stage.refuseSystemRoleDelete(ctx, semantic, actor)
	}
	if err == nil {
		err = stage.requireActiveTarget(ctx, writer, budget)
	}
	// Право спрашивается по OLD после последнего physical wait и единственного final clock.
	for q := range stage.questions.roots {
		if err != nil {
			break
		}
		var allowed bool
		allowed, err = semantic.SemanticRelationChecker().Check(ctx, q.subject, q.relation, q.objectType+":"+q.objectID)
		if err == nil && !allowed {
			err = iamerr.Wrapf(iamerr.ErrPermissionDenied, "CRUD authority denied")
		}
		if err != nil {
			break
		}
	}
	if err == nil && stage.account != nil {
		err = stage.account.authorize(ctx, semantic)
		if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
			err = iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
		}
	}
	if err == nil && trackDelete {
		err = writer.commandWindow.seal(writer, actor)
	}
	return semantic, err
}

// The proposal has rechecked the exact OLD row under the final fence.
// Preserve the existing not-found path. A missing row cannot be deleted.
func (stage *crudStage) requireActiveTarget(ctx context.Context, w *authorityWriteTx, budget *relverdict.AdministrativeReadBudget) error {
	switch stage.intent.Command {
	case "account.create":
		return nil
	case "service_account.create", "project.create":
		if stage.capture.NativeType != "account" {
			return kaname.ErrSourceUnconfirmed
		}
		return w.requireActiveEffect(ctx, domain.AccountID(stage.capture.NativeID), budget)
	}
	var source struct {
		Primary struct {
			Row *struct {
				ID      string           `json:"id"`
				Account domain.AccountID `json:"account_id"`
				Project domain.ProjectID `json:"project_id"`
			} `json:"row"`
		} `json:"primary"`
	}
	if err := json.Unmarshal(stage.capture.Sources, &source); err != nil {
		return err
	}
	row := source.Primary.Row
	if row == nil {
		return nil
	}
	id := row.Account
	switch stage.intent.Command {
	case "account.delete":
		id = domain.AccountID(row.ID)
	case "service_account.delete", "project.delete":
	case "role.delete":
		if row.Project != "" {
			return w.requireActiveProject(ctx, row.Project, budget)
		}
	default:
		return kaname.ErrSourceUnconfirmed
	}
	return w.requireActiveEffect(ctx, id, budget)
}

func (stage *crudStage) refuseSystemRoleDelete(ctx context.Context, semantic *semanticAuthorityWriteTx, actor domain.Subject) error {
	checker := semantic.SemanticRelationChecker()
	subject := subjectPolicyKey(actor)
	allowed, err := authzguard.SubjectIsClusterAdminPlainE(ctx, checker, subject)
	if err == nil && !allowed {
		allowed, err = checker.Check(ctx, subject, "v_delete", stage.capture.NativeType+":"+stage.capture.NativeID)
	}
	if err != nil {
		return err
	}
	if !allowed {
		return iamerr.Wrapf(iamerr.ErrPermissionDenied, "CRUD authority denied")
	}
	return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "System role %s cannot be deleted", stage.capture.NativeID)
}

func crudActor(key string) (domain.Subject, error) {
	typ, id, ok := strings.Cut(key, ":")
	actor := domain.Subject{Type: domain.SubjectType(typ), ID: domain.SubjectID(id)}
	if !ok || actor.Validate() != nil || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) || subjectPolicyKey(actor) != key {
		return domain.Subject{}, kaname.ErrSourceUnconfirmed
	}
	return actor, nil
}
