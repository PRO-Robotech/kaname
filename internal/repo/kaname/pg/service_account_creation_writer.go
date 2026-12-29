// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type enrolledServiceAccountCreation struct{ login *RolePolicyWriters }

type serviceAccountCreationAttempt struct {
	*policyLeaseTx
	review *serviceAccountCreationGrantReview
}

func (a *serviceAccountCreationAttempt) Commit(ctx context.Context) error {
	a.review.census.held.source.lifetime.close()
	return a.policyLeaseTx.Commit(ctx)
}

func (a *serviceAccountCreationAttempt) Rollback(ctx context.Context) error {
	a.review.census.held.source.lifetime.close()
	return a.policyLeaseTx.Rollback(ctx)
}

func (e *enrolledServiceAccountCreation) CreateServiceAccount(ctx context.Context, target domain.ServiceAccount, actor domain.Subject) (domain.ServiceAccount, error) {
	if e == nil || e.login == nil || e.login.policy == nil || e.login.policy.repo == nil || e.login.policy.repo.master == nil ||
		e.login.runtimeOID == 0 || e.login.runtimeName == "" {
		return domain.ServiceAccount{}, iamerr.ErrUnavailable
	}
	if (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) ||
		actor.Validate() != nil || !nativeQuestionToken(string(actor.ID)) || actor != grantpolicy.Actor(ctx) {
		return domain.ServiceAccount{}, iamerr.ErrUnauthenticated
	}
	target.Labels, target.AccessLabels = maps.Clone(target.Labels), maps.Clone(target.AccessLabels)
	auditID := newAuditEventID()
	ctx, trace := startServiceAccountCreateTrace(ctx)
	var created domain.ServiceAccount
	err := executePreparedAttempts(ctx, func(ctx context.Context) (*serviceAccountCreationAttempt, error) {
		policy := e.login.policy
		conn, err := policy.repo.master.Acquire(ctx)
		if err != nil {
			return nil, err
		}
		var reserved *reservedPolicyDiscovery
		transferred := false
		defer func() {
			if !transferred {
				releasePolicyDiscoveryLease(ctx, conn, reserved)
			}
		}()
		if len(target.AccessLabels) == 0 && preparedPolicyPopulationRetry(ctx) {
			if policy.repo.fullContract == nil {
				// Gen1 signed entry requires an unlocked backend. After a stale
				// population, let admitted writers finish before taking a new
				// snapshot. Autocommit releases the lock before discovery.
				noteServiceAccountCreatePhase(ctx, saCreateWaitSnapshotWriters)
				err = awaitSnapshotWriters(ctx, conn)
				var interrupted *pgconn.PgError
				if ctx.Err() == nil && errors.As(err, &interrupted) && (interrupted.Code == "57014" || interrupted.Code == "55P03") {
					// The server ended the autocommit wait before discovery.
					// Preserve the cause internally without retrying a timeout.
					slog.WarnContext(ctx, "service account create snapshot wait interrupted", "sqlstate", interrupted.Code)
					return nil, errors.Join(iamerr.ErrUnavailable, err)
				}
			} else {
				noteServiceAccountCreatePhase(ctx, saCreateReservePolicyDiscovery)
				reserved, err = policy.reserveResourcePolicyDiscovery(ctx, conn)
			}
			if err != nil {
				return nil, err
			}
		}
		review, err := stageServiceAccountCreation(ctx, policy, conn.Conn(), target, actor)
		if err != nil {
			return nil, err
		}
		review.plan.reservedDiscovery = reserved
		noteServiceAccountCreatePhase(ctx, saCreateOpenWriter)
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			review.census.held.source.lifetime.close()
			return nil, err
		}
		transferred = true
		return &serviceAccountCreationAttempt{policyLeaseTx: &policyLeaseTx{Tx: tx, conn: conn, reserved: reserved}, review: review}, nil
	}, func(ctx context.Context, a *serviceAccountCreationAttempt) error {
		var err error
		created, err = e.createWithHeldGrant(ctx, a.Tx, a.review, auditID)
		if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
			return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
		}
		if err != nil {
			return err
		}
		noteServiceAccountCreatePhase(ctx, saCreateRecordEffect)
		return shared.RecordOperationEffect(ctx, a.Tx)
	})
	if err != nil {
		if trace != nil {
			trace.report(ctx, err)
		}
		return domain.ServiceAccount{}, serviceAccountCreationError(err, target)
	}
	return created, nil
}

func stageServiceAccountCreation(ctx context.Context, policy *GrantPolicyWriters, conn *pgx.Conn, target domain.ServiceAccount, actor domain.Subject) (review *serviceAccountCreationGrantReview, err error) {
	noteServiceAccountCreatePhase(ctx, saCreateOpenDiscovery)
	life, err := newResourceAttemptLifetime(conn, policy.bundle)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			life.close()
		}
	}()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err == nil {
			noteServiceAccountCreatePhase(ctx, saCreateCloseDiscovery)
		}
		if cleanup := policyRollback(ctx, tx); cleanup != nil {
			review, err = nil, errors.Join(err, cleanup)
		}
	}()
	noteServiceAccountCreatePhase(ctx, saCreateCaptureCensus)
	source, err := newResourceSourceCapture(tx, preparedAdministrativeReadBudget(ctx), life)
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	source.remainingBytes = &remaining
	parents, err := newResourceParentCapture(tx, source)
	if err != nil {
		return nil, err
	}
	census, err := captureServiceAccountCreationCensus(ctx, parents, target, actor)
	if err != nil {
		return nil, err
	}
	noteServiceAccountCreatePhase(ctx, saCreatePrepareReview)
	review, err = census.prepareGrantReview(ctx, policy)
	if err != nil {
		return nil, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateSealSources)
	if err = source.seal(); err != nil {
		return nil, err
	}
	return review, nil
}

func (e *enrolledServiceAccountCreation) createWithHeldGrant(ctx context.Context, tx pgx.Tx, review *serviceAccountCreationGrantReview, auditID string) (domain.ServiceAccount, error) {
	noteServiceAccountCreatePhase(ctx, saCreateValidateIntent)
	var empty domain.ServiceAccount
	policy := e.login.policy
	census, plan := review.census, review.plan
	source := census.held.source
	life := source.lifetime
	if life.conn != tx.Conn() || life.ended || life.prepared != nil || life.bundle != policy.bundle || !source.sealed ||
		plan == nil || plan.native == nil || plan.producers == nil ||
		plan.nativeBudget != source.budget || plan.request.actor != census.actor {
		return empty, kaname.ErrSourceUnconfirmed
	}
	intent := plan.intent(life.bundle)
	if intent.Kind != kaname.AuthorityResource || intent.Plan.Mode != kaname.AuthorityFenceGlobal {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := validateAuthorityIntent(intent); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateSignedEntry)
	w, err := e.enterServiceAccountCreation(ctx, tx, intent, plan, census.target.AccountID)
	if err != nil {
		return empty, err
	}
	// Stabilize issuer epochs before taking insertion and outbox waits.
	noteServiceAccountCreatePhase(ctx, saCreateHoldPolicy)
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreatePrewait)
	if err = e.prewait(ctx, w, census, auditID); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreatePrepareSourceRecheck)
	if err = life.prepare(w); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateRecheckSources)
	if err = source.recheck(ctx, w); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateRecheckRoleProjections)
	projections, err := census.held.observeRoleProjections(ctx, w)
	if err != nil {
		return empty, err
	}
	// Compare the ordered population, including newly appearing receipts.
	noteServiceAccountCreatePhase(ctx, saCreateRecheckProducerReceipts)
	index := 0
	if err = visitActorReceiptPopulation(ctx, tx, census.actor, source.budget, source.remainingBytes, func(row producerReceiptWitness) error {
		if index >= len(plan.producers.receipts) || row != plan.producers.receipts[index] {
			return kaname.ErrAuthorityClassificationChanged
		}
		index++
		return nil
	}); err != nil {
		return empty, err
	}
	if index != len(plan.producers.receipts) {
		return empty, kaname.ErrAuthorityClassificationChanged
	}
	noteServiceAccountCreatePhase(ctx, saCreateRefreshPolicy)
	if err = policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateBindSources)
	if err = life.bind(w); err != nil {
		return empty, err
	}
	issuer := &plannedSemanticWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, life.bundle), actor: census.actor, nativeDeclared: len(plan.native.questions) != 0}
	noteServiceAccountCreatePhase(ctx, saCreateRequireActiveEffect)
	if err = w.requireActiveEffect(ctx, census.target.AccountID, source.budget); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateAuthorize)
	if err = review.checkGrantAt(ctx, issuer, projections); err != nil {
		return empty, err
	}
	noteServiceAccountCreatePhase(ctx, saCreateApply)
	return e.apply(ctx, issuer, census)
}

func (e *enrolledServiceAccountCreation) enterServiceAccountCreation(ctx context.Context, tx pgx.Tx, intent kaname.AuthorityWriteIntent, plan *policyPlan, account domain.AccountID) (*authorityWriteTx, error) {
	if len(intent.Owners) != 1 || intent.Owners[0] != (kaname.AuthorityOwnerRef{Kind: "account", ID: string(account)}) ||
		plan.population == nil || !plan.population.valid() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	repo := e.login.policy.repo
	if repo.fullContract != nil {
		owners, err := json.Marshal(intent.Owners)
		if err != nil {
			return nil, err
		}
		return repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, nil, false, "decision", plan)
	}
	population := *plan.population
	encoded, err := population.json()
	if err != nil {
		return nil, err
	}
	identity := intent.Bundle.Identity()
	var at time.Time
	const entry = `SELECT kaname.authority_sa_create_enter_prepared_v1($1,$2,$3,$4,$5::jsonb,$6::oid,$7)`
	err = tx.QueryRow(ctx, entry, string(account), identity.ModelID, identity.CatalogID, identity.ProjectorVersion,
		encoded, e.login.runtimeOID, e.login.runtimeName).Scan(&at)
	if err != nil {
		return nil, serviceAccountCreationEntryError(err)
	}
	return &authorityWriteTx{
		population: &population,
		writeTx:    &writeTx{readTx: readTx{tx: tx}},
		fence:      authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()},
	}, ctx.Err()
}

func (e *enrolledServiceAccountCreation) prewait(ctx context.Context, w *authorityWriteTx, census *serviceAccountCreationCensus, auditID string) error {
	target := census.target
	labels, err := marshalLabels(target.Labels)
	if err != nil {
		return err
	}
	protectedLabels, err := marshalLabels(target.AccessLabels)
	if err != nil {
		return err
	}
	input, err := json.Marshal(struct {
		ID           domain.ServiceAccountID `json:"id"`
		AccountID    domain.AccountID        `json:"account_id"`
		Name         domain.SvcAccountName   `json:"name"`
		Description  domain.Description      `json:"description"`
		Labels       json.RawMessage         `json:"labels"`
		AccessLabels json.RawMessage         `json:"access_labels"`
	}{target.ID, target.AccountID, target.Name, target.Description, labels, protectedLabels})
	if err != nil {
		return err
	}
	b := census.held.source.budget
	if err = chargeNativePolicyBudget(b, 0, 1); err != nil {
		return err
	}
	var cost struct{ Rows, Reads int }
	const query = `SELECT kaname.authority_sa_create_prewait_v1($1::jsonb,$2,$3,$4,$5,$6,$7::oid,$8)`
	if err = w.tx.QueryRow(ctx, query, input, census.actor.Type, census.actor.ID, auditID,
		b.RemainingRows(), b.RemainingReads(), e.login.runtimeOID, e.login.runtimeName).Scan(&cost); err != nil {
		return serviceAccountCreationEntryError(err)
	}
	// The SQL input minimum reserves headroom for optional Apply work.
	// The receipt charges the work performed, including the empty-label path.
	if cost.Rows < 24 || cost.Reads < 48 {
		return kaname.ErrSourceUnconfirmed
	}
	return chargeNativePolicyBudget(b, cost.Rows, cost.Reads)
}

func (e *enrolledServiceAccountCreation) apply(ctx context.Context, w *plannedSemanticWriteTx, census *serviceAccountCreationCensus) (domain.ServiceAccount, error) {
	var empty domain.ServiceAccount
	life := census.held.source.lifetime
	if !w.validActor(census.actor) || !life.valid(w.authorityWriteTx, w.bundle) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	b := census.held.source.budget
	if err := prepareOperationCreation(ctx, w.tx, b); err != nil {
		return empty, err
	}
	if err := chargeNativePolicyBudget(b, 0, 1); err != nil {
		return empty, err
	}
	var result struct {
		ServiceAccount struct {
			ID            domain.ServiceAccountID `json:"id"`
			AccountID     domain.AccountID        `json:"account_id"`
			Name          domain.SvcAccountName   `json:"name"`
			Description   domain.Description      `json:"description"`
			Labels        domain.Labels           `json:"labels"`
			AccessLabels  domain.Labels           `json:"access_labels"`
			CreatedAt     time.Time               `json:"created_at"`
			Enabled       bool                    `json:"enabled"`
			CreatedByType domain.SubjectType      `json:"created_by_type"`
			CreatedByID   domain.SubjectID        `json:"created_by_id"`
		} `json:"service_account"`
		DecisionAt  time.Time `json:"decision_at"`
		Rows, Reads int
	}
	const query = `SELECT kaname.authority_sa_create_apply_v1($1,$2,$3,$4::oid,$5)`
	if err := w.tx.QueryRow(ctx, query, life.at, b.RemainingRows(), b.RemainingReads(),
		e.login.runtimeOID, e.login.runtimeName).Scan(&result); err != nil {
		return empty, serviceAccountCreationEntryError(err)
	}
	target, actual := census.target, result.ServiceAccount
	creator := domain.Subject{Type: actual.CreatedByType, ID: actual.CreatedByID}
	if result.Rows < 16 || result.Reads < 23 || !result.DecisionAt.Equal(life.at) ||
		!actual.CreatedAt.Equal(life.at) || !actual.Enabled || creator != census.actor ||
		actual.ID != target.ID || actual.AccountID != target.AccountID || actual.Name != target.Name || actual.Description != target.Description ||
		actual.Labels == nil || !maps.Equal(actual.Labels, target.Labels) ||
		actual.AccessLabels == nil || !maps.Equal(actual.AccessLabels, target.AccessLabels) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(b, result.Rows, result.Reads); err != nil {
		return empty, err
	}
	return domain.ServiceAccount{
		ID: actual.ID, AccountID: actual.AccountID, Name: actual.Name, Description: actual.Description,
		Labels: actual.Labels, AccessLabels: actual.AccessLabels, CreatedAt: actual.CreatedAt, Enabled: actual.Enabled, CreatedBy: creator,
	}, ctx.Err()
}

func serviceAccountCreationEntryError(err error) error {
	var refusal *pgconn.PgError
	if errors.As(err, &refusal) && refusal.Code == "42883" &&
		refusal.Position == int32(len("SELECT ")+1) && refusal.InternalPosition == 0 && refusal.Where == "" {
		return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return err
}

func serviceAccountCreationError(err error, target domain.ServiceAccount) error {
	if errors.Is(err, iamerr.ErrAborted) {
		return err
	}
	var refusal *pgconn.PgError
	if errors.As(err, &refusal) {
		switch refusal.Code {
		case "23505":
			return mapErr(err, "", string(target.Name))
		case "23503":
			return mapErr(err, "", string(target.AccountID))
		case "42501":
			if refusal.ConstraintName == "service_account_create_apply" {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Apply access label authority denied")
			}
			return errors.Join(iamerr.ErrUnavailable, err)
		case "54000", "P1036":
			return errors.Join(iamerr.ErrUnavailable, err)
		}
	}
	if errors.Is(err, kaname.ErrAuthorityClassificationChanged) || errors.Is(err, kaname.ErrSourceUnconfirmed) ||
		errors.Is(err, kaname.ErrSourceReadLimit) || errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	return err
}
