// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/anypb"
)

// UserUnblockWriter uses the selected generation's finite LOGIN and enrolled commands.
type UserUnblockWriter struct {
	policy  *GrantPolicyWriters
	primary *Repository
	gen1    *userUnblockGen1Preparation
	full    *userUnblockFullProfile
	ports   userUnblockSignedPorts
}

type userUnblockSignedPorts struct {
	reserve, readback, execute string
	apply                      userUnblockApplyPort
}

func NewStagedUserUnblockWriter(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*UserUnblockWriter, error) {
	p, err := newUserUnblockGen1Preparation(ctx, primary, seat, bundle)
	if err != nil {
		return nil, err
	}
	err = pgx.BeginTxFunc(ctx, seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		return verifyUserUnblockGen1Effects(ctx, tx, p.runtimeOID, p.runtimeName, bundle)
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return &UserUnblockWriter{
		policy: p.policy, primary: primary, gen1: p,
		ports: userUnblockSignedPorts{
			reserve:  `SELECT kaname.authority_user_unblock_gen1_reserve_v1($1)`,
			readback: userUnblockGen1ReadbackSQL,
			execute:  `SELECT kaname.authority_user_unblock_gen1_execute_v1($1)`,
			apply:    userUnblockGen1Apply,
		},
	}, nil
}

func verifyUserUnblockGen1Effects(ctx context.Context, tx pgx.Tx, runtimeOID uint32, runtimeName string, bundle *granteffect.Bundle) error {
	for _, catalog := range []string{userUnblockGen1HoldCatalogSQL, userUnblockGen1EffectCatalogSQL} {
		if err := requireCredentialWriterProof(ctx, tx, catalog, runtimeOID, nil, true); err != nil {
			return err
		}
	}
	id := bundle.Identity()
	return requireCredentialWriterProof(ctx, tx, `SELECT kaname.authority_user_unblock_gen1_effects_ready_v1($1::oid,$2,$3,$4,$5)`,
		runtimeOID, runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion)
}

type userUnblockCommand struct {
	actor   domain.Subject
	target  domain.UserID
	home    domain.AccountID
	request string
	audit   string
}

type userUnblockPending struct {
	image    userUnblockRowProof
	metadata []byte
}

// UnblockUser runs after ClaimForExecution. Execute persists the terminal
// operation together with the identity effect before the same commit.
func (p *UserUnblockWriter) UnblockUser(ctx context.Context, actor domain.Subject, target domain.UserID, home domain.AccountID, request string) (*anypb.Any, error) {
	if p == nil || p.primary == nil || p.policy == nil || (p.gen1 == nil) == (p.full == nil) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := requireUserUnblockCaller(ctx, actor); err != nil {
		return nil, err
	}
	if !nativeQuestionToken(string(target)) || !nativeQuestionToken(request) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := p.confirmRequestPin(ctx); err != nil {
		if isUserUnblockUnavailable(err) {
			logUserUnblockUnavailable(ctx, unblockStageRequestPin, err)
		}
		return nil, err
	}
	command := userUnblockCommand{actor: actor, target: target, home: home, request: request, audit: newAuditEventID()}
	conn, err := p.policy.repo.master.Acquire(ctx)
	if err != nil {
		mapped := mapErr(err, "User.Unblock", string(target))
		if isUserUnblockUnavailable(mapped) {
			logUserUnblockUnavailable(ctx, unblockStageWriterConnection, err)
		}
		return nil, mapped
	}
	defer conn.Release()
	var response *anypb.Any
	work := granteffect.NewProofBudget()
	stage := unblockStageExecution
	reservationConflicts := 0
	err = executePreparedAttempts(ctx, func(attempt context.Context) (*userUnblockReserved, error) {
		reserved, openErr := p.open(attempt, conn, command, &stage)
		var pe *pgconn.PgError
		if stage == unblockStageEffectReservation && errors.As(openErr, &pe) && pe.Code == "55P03" {
			reservationConflicts++
		}
		return reserved, openErr
	}, func(attempt context.Context, reserved *userUnblockReserved) error {
		var applyErr error
		response, applyErr = reserved.execute(attempt, work, &stage)
		if applyErr != nil {
			return applyErr
		}
		stage = unblockStageFinalize
		return shared.RecordOperationEffect(attempt, reserved.tx)
	})
	if reservationConflicts != 0 {
		// Report after leaving the transaction, including retries that recovered.
		slog.WarnContext(ctx, "signed user unblock reservation contention", "stage", userUnblockStageLabels[unblockStageEffectReservation],
			"sqlstate", "55P03", "attempts", reservationConflicts)
	}
	if err != nil {
		var pe *pgconn.PgError
		if errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) ||
			errors.Is(err, kaname.ErrSemanticIdentityUnavailable) ||
			(errors.As(err, &pe) && (pe.Code == "42501" || pe.Code == "55000" || pe.Code == "54000" || pe.Code == "P1036")) {
			logUserUnblockUnavailable(ctx, stage, err)
			return nil, iamerr.ErrUnavailable
		}
		mapped := mapUnblockAttemptError(err, string(target), stage)
		if isUserUnblockUnavailable(mapped) {
			logUserUnblockUnavailable(ctx, stage, err)
		} else if errors.Is(mapped, iamerr.ErrAborted) {
			// Only closed labels. Never log the user, operation, SQL or cause text.
			state := "other"
			if errors.As(err, &pe) && pe != nil {
				state = userUnblockDiagnosticSQLState(pe.Code)
			}
			slog.WarnContext(ctx, "signed user unblock conflict", "stage", userUnblockStageLabels[stage],
				"sqlstate", state, "source", policyFenceSerializationSource(err))
		}
		return nil, mapped
	}
	return response, nil
}

type userUnblockStage uint8

const (
	unblockStageExecution userUnblockStage = iota
	unblockStageRequestPin
	unblockStageWriterConnection
	unblockStageClaimedOperationRead
	unblockStageDiscovery
	unblockStageSignedSourceHold
	unblockStageHeldScopeMatch
	unblockStageHeldSourceCapture
	unblockStageIssuerQuestions
	unblockStageEffectReservation
	unblockStagePolicyProtection
	unblockStageOperationReadback
	unblockStageGrantProof
	unblockStageResponseEncode
	unblockStageSignedEffect
	unblockStageFinalize
)

var userUnblockStageLabels = [...]string{
	unblockStageExecution:            "execution",
	unblockStageRequestPin:           "request_pin",
	unblockStageWriterConnection:     "writer_connection",
	unblockStageClaimedOperationRead: "claimed_operation_read",
	unblockStageDiscovery:            "discovery",
	unblockStageSignedSourceHold:     "signed_source_hold",
	unblockStageHeldScopeMatch:       "held_scope_match",
	unblockStageHeldSourceCapture:    "held_source_capture",
	unblockStageIssuerQuestions:      "issuer_questions",
	unblockStageEffectReservation:    "effect_reservation",
	unblockStagePolicyProtection:     "policy_protection",
	unblockStageOperationReadback:    "operation_readback",
	unblockStageGrantProof:           "grant_proof",
	unblockStageResponseEncode:       "response_encode",
	unblockStageSignedEffect:         "signed_effect",
	unblockStageFinalize:             "finalize",
}

func isUserUnblockUnavailable(err error) bool {
	return errors.Is(err, iamerr.ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// The public operation keeps the fixed Unavailable response. Server logs keep
// a fixed stage and reason class without target IDs or error text.
func logUserUnblockUnavailable(ctx context.Context, stage userUnblockStage, err error) {
	label := "unknown"
	if int(stage) < len(userUnblockStageLabels) {
		label = userUnblockStageLabels[stage]
	}
	var sqlErr *pgconn.PgError
	var class string
	switch {
	case preparedCleanupFailed(err):
		class = "transaction_cleanup"
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		class = "context_ended"
	case errors.Is(err, kaname.ErrSourceUnconfirmed):
		class = "source_unconfirmed"
	case errors.Is(err, kaname.ErrSourceReadLimit):
		class = "source_budget"
	case errors.Is(err, kaname.ErrSemanticIdentityUnavailable):
		class = "semantic_identity"
	case errors.Is(err, authzsnapshot.ErrUnconfirmed):
		class = "snapshot_unconfirmed"
	case errors.As(err, &sqlErr) && sqlErr != nil:
		slog.WarnContext(ctx, "signed user unblock unavailable", "stage", label, "reason_class", "database",
			"sqlstate", userUnblockDiagnosticSQLState(sqlErr.Code))
		return
	default:
		class = "unavailable"
	}
	slog.WarnContext(ctx, "signed user unblock unavailable", "stage", label, "reason_class", class)
}

// Only known conflict, availability and connection states may appear in logs.
func userUnblockDiagnosticSQLState(code string) string {
	switch code {
	case "08000", "08001", "08003", "08004", "08006", "08007", "08P01",
		"40001", "40P01", "42501", "53300", "54000", "55000", "55P03", "57P03", "P1036":
		return code
	default:
		return "other"
	}
}

func (p *UserUnblockWriter) confirmRequestPin(ctx context.Context) error {
	pin, pinned := authzsnapshot.FromContext(ctx)
	published := p.full != nil && p.full.revision > 0
	if published != pinned || (pinned && (pin == nil || pin.Revision != p.full.revision ||
		pin.Digest != p.full.digest || pin.CatalogID != p.full.catalog)) {
		return errors.Join(iamerr.ErrUnavailable, authzsnapshot.ErrUnconfirmed)
	}
	return ctx.Err()
}

// The participant has no SELECT on operations. Observe the exact claimed
// image on the primary runtime, then require signed Hold to capture it.
func (p *UserUnblockWriter) pending(ctx context.Context, cmd userUnblockCommand, budget *relverdict.AdministrativeReadBudget) (userUnblockPending, error) {
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return userUnblockPending{}, err
	}
	const query = `
SELECT o.xmin::text,encode(sha256(record_send(o)),'hex'),o.metadata_data
FROM ONLY kaname.operations o WHERE o.id=$1 AND NOT o.done AND NOT o.user_access_labels
  AND o.modified_at>o.created_at
  AND num_nonnulls(o.error_code,o.error_message,o.error_details,o.response_type,o.response_data)=0
  AND (o.principal_type,o.principal_id,o.created_by,o.resource_id,coalesce(o.account_id,''))=($2,$3,$3,$4,$5)
  AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UnblockUserMetadata'
  AND octet_length(o.metadata_data) BETWEEN 1 AND 256`
	var pending userUnblockPending
	err := p.primary.master.QueryRow(ctx, query, cmd.request, cmd.actor.Type, cmd.actor.ID, cmd.target, cmd.home).
		Scan(&pending.image.Xmin, &pending.image.SHA256, &pending.metadata)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !validUserUnblockMetadata(pending.metadata, cmd.target, cmd.home)) {
		return userUnblockPending{}, kaname.ErrSourceUnconfirmed
	}
	return pending, err
}

func (p *UserUnblockWriter) open(ctx context.Context, conn *pgxpool.Conn, command userUnblockCommand, stage *userUnblockStage) (_ *userUnblockReserved, err error) {
	*stage = unblockStageClaimedOperationRead
	budget := preparedAdministrativeReadBudget(ctx)
	pending, err := p.pending(ctx, command, budget)
	if err != nil {
		return nil, err
	}
	*stage = unblockStageDiscovery
	if preparedPolicyPopulationRetry(ctx) {
		if err := awaitSnapshotWriters(ctx, conn); err != nil {
			return nil, err
		}
	}
	snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	plan, expected, err := p.discover(ctx, snapshot, command, budget)
	if err = preparedEntryFailure(err, policyRollback(ctx, snapshot)); err != nil {
		return nil, err
	}
	*stage = unblockStageSignedSourceHold
	population, err := plan.population.json()
	if err != nil {
		return nil, err
	}

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = preparedEntryFailure(err, policyRollback(ctx, tx))
		}
	}()
	if err = chargeNativePolicyBudget(budget, 3, 1); err != nil {
		return nil, err
	}
	var heldScope userUnblockGen1HeldScope
	at, err := p.prepareAndHold(ctx, tx, population, command, plan, &heldScope)
	if err != nil {
		return nil, err
	}
	*stage = unblockStageHeldScopeMatch
	s := &userUnblockHeldSources{tx: tx, bundle: p.policy.bundle, budget: budget, applyPort: p.ports.apply,
		cutoff: heldScope.Cutoff, scope: heldScope.Scope, target: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(command.target)}}
	if s.scope.Request != command.request || s.scope.ActorType != command.actor.Type || s.scope.Actor != command.actor.ID ||
		s.scope.Target != command.target || s.scope.Home != command.home || s.scope.RequestImage != pending.image {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if !s.matchesDiscovery(expected) {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	*stage = unblockStageHeldSourceCapture
	if err = s.captureSignedSources(ctx); err != nil {
		return nil, err
	}
	*stage = unblockStageIssuerQuestions
	if err = s.requireIssuerQuestions(command.actor, plan); err != nil {
		return nil, err
	}
	*stage = unblockStageEffectReservation
	if err = s.reserveSigned(ctx, p.ports.reserve, command.audit); err != nil {
		return nil, err
	}
	w := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: tx}}, population: plan.population,
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at}}
	*stage = unblockStagePolicyProtection
	if err = p.policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return nil, err
	}
	planned := &plannedSemanticWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, s.bundle), actor: command.actor, nativeDeclared: true}
	return &userUnblockReserved{authorityWriteTx: w, planned: planned, held: s, plan: plan, pendingMetadata: pending.metadata, ports: p.ports}, nil
}

func (p *UserUnblockWriter) prepareAndHold(ctx context.Context, tx pgx.Tx, population []byte, command userUnblockCommand,
	plan *policyPlan, held *userUnblockGen1HeldScope,
) (time.Time, error) {
	if p.full != nil {
		return p.prepareAndHoldFull(ctx, tx, population, command, plan.nativeBudget, held)
	}
	at, err := p.gen1.prepare(ctx, tx, population, command.actor, command.target, command.request)
	if err != nil {
		return time.Time{}, err
	}
	return at, p.gen1.holdScope(ctx, tx, plan, held)
}

func (s *userUnblockHeldSources) captureSignedSources(ctx context.Context) error {
	if err := chargeNativePolicyBudget(s.budget, 1, 1); err != nil {
		return err
	}
	if err := s.tx.QueryRow(ctx, `SELECT kaname.authority_protocol_attestation()->>'nonce'`).Scan(&s.nonce); err != nil {
		return err
	}
	if s.nonce == "" {
		return kaname.ErrSourceUnconfirmed
	}
	if s.scope.Status == domain.InviteStatusActive {
		return s.captureActiveDisclosure(ctx)
	}
	if err := s.captureBlocked(ctx); err != nil {
		return err
	}
	return s.captureDisclosure(ctx)
}

func userUnblockReservationBusy(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "55P03" && pe.ConstraintName == "kaname_user_unblock_effect_busy_v1"
}

func mapUnblockAttemptError(err error, target string, stage userUnblockStage) error {
	// The executor has already produced a closed conflict after three
	// confirmed rollbacks. Mapping its inner lock error again would turn
	// that outcome into a generic database outage.
	var exhausted preparedAttemptsExhausted
	if stage == unblockStageEffectReservation && errors.As(err, &exhausted) &&
		errors.Is(err, iamerr.ErrAborted) && userUnblockReservationBusy(err) {
		return err
	}
	return mapErr(err, "User.Unblock", target)
}

func (s *userUnblockHeldSources) reserveSigned(ctx context.Context, query, audit string) error {
	if err := chargeNativePolicyBudget(s.budget, 4+2*len(s.scope.Memberships), 18); err != nil {
		return err
	}
	_, err := s.tx.Exec(ctx, query, audit)
	return classifyUnblockReservation(err)
}

func classifyUnblockReservation(err error) error {
	if userUnblockReservationBusy(err) {
		// Only the pinned pre-effect reservation can return this marker.
		// Retry the full preparation after rollback, never an arbitrary lock
		// timeout in the caller, the apply path or the commit.
		return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
	}
	return err
}

type userUnblockReserved struct {
	*authorityWriteTx
	planned         *plannedSemanticWriteTx
	held            *userUnblockHeldSources
	plan            *policyPlan
	pendingMetadata []byte
	ports           userUnblockSignedPorts
}

func (e *userUnblockReserved) execute(ctx context.Context, work *granteffect.ProofBudget, stage *userUnblockStage) (*anypb.Any, error) {
	*stage = unblockStageOperationReadback
	s, w := e.held, e.planned
	if err := chargeNativePolicyBudget(s.budget, 4, 3); err != nil {
		return nil, err
	}
	readback, err := readUserUnblockSignedRequest(ctx, s.tx, e.ports.readback, w.actor, s.scope.Target, s.scope.Request)
	if err != nil {
		return nil, err
	}
	if readback.Status != s.scope.Status || readback.Home != s.scope.Home || !bytes.Equal(readback.Metadata, e.pendingMetadata) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	*stage = unblockStageGrantProof
	if err = s.evaluate(ctx, w, e.plan, work); err != nil {
		return nil, err
	}
	*stage = unblockStageResponseEncode
	response, err := s.operationResponse(ctx, w)
	if err != nil {
		return nil, err
	}
	*stage = unblockStageSignedEffect
	var appliedAt time.Time
	if err = s.tx.QueryRow(ctx, e.ports.execute, response.Value).Scan(&appliedAt); err != nil {
		return nil, err
	}
	if !appliedAt.Equal(w.fence.decisionAt) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return response, ctx.Err()
}
