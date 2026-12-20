// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
)

type ordinaryRegistrationSeat struct {
	issuer     *ordinaryRegistrationIssuer
	recipients *ordinaryRegistrationRecipients
	tuple      service.RelationTuple
	program    registrationSemanticProgram
}

func (e *resourcePublicationExecutor) prepareOrdinaryRegistration(ctx context.Context, tx pgx.Tx, proposal *resourceDecisionProposal,
	stage *resourceRegistrationStage, recipients *ordinaryRegistrationRecipients, issuer *ordinaryRegistrationIssuer,
) (*ordinaryRegistrationSeat, *authorityWriteTx, error) {
	if e == nil || e.repo == nil || e.repo.master == nil || e.runtimeOID == 0 || e.runtimeName == "" || tx == nil ||
		stage == nil || stage.registration == nil || stage.registration.parents == nil || stage.source == nil ||
		issuer == nil || issuer.stage != stage || issuer.plan == nil || issuer.plan.native == nil || issuer.plan.producers == nil ||
		issuer.proposal != nil || issuer.writer != nil || issuer.rechecked ||
		recipients == nil || recipients.topology == nil || recipients.initialRegistrationCapture == nil ||
		recipients.initialRegistrationBindingCensus == nil || recipients.heldBy != nil {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	registration, source, footprint := stage.registration, stage.source, stage.footprint
	lifetime, budget, plan := source.lifetime, source.budget, issuer.plan
	if lifetime == nil || lifetime.ended || lifetime.prepared != nil || lifetime.writer != nil || lifetime.bundle == nil ||
		lifetime.conn == nil || lifetime.conn != tx.Conn() || source.conn != lifetime.conn || !source.sealed || budget == nil ||
		registration.parents.source != source || registration.input.Action != kaname.ResourceDecisionRegister ||
		len(registration.input.InitialAccessLabels) != 0 || !registration.module.valid() ||
		proposal == nil || proposal.lifetime != lifetime || proposal.prepared != nil || proposal.enrolled || len(proposal.payload) == 0 ||
		footprint.sourceWrite || footprint.plan.Mode != kaname.AuthorityFenceGlobal ||
		!plan.global || plan.request.kind != kaname.AuthorityResource || plan.native.bundle != lifetime.bundle ||
		plan.nativeBudget != budget || plan.population == nil || recipients.registration != registration ||
		recipients.source != source || recipients.topology.source != source || recipients.actor != plan.request.actor ||
		plan.request.actor != (domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(registration.module.actor)}) {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	if err := validateAuthorityIntent(kaname.AuthorityWriteIntent{Kind: kaname.AuthorityResource, Plan: footprint.plan, Owners: footprint.owners, Bundle: lifetime.bundle}); err != nil {
		return nil, nil, err
	}
	if e.repo.fullContract != nil && !e.repo.fullContractMatches(lifetime.bundle) {
		return nil, nil, kaname.ErrSemanticIdentityUnavailable
	}
	owners, err := json.Marshal(append([]kaname.AuthorityOwnerRef{}, footprint.owners...))
	if err != nil {
		return nil, nil, err
	}
	population, err := plan.population.json()
	if err != nil {
		return nil, nil, err
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, nil, err
	}
	identity := lifetime.bundle.Identity()
	var held struct {
		EntryAt time.Time `json:"entry_at"`
		Rows    int       `json:"rows"`
		Reads   int       `json:"reads"`
		Program struct {
			Tuple service.RelationTuple `json:"tuple"`
			registrationSemanticProgram
		} `json:"program"`
	}
	const query = `SELECT kaname._authority_ordinary_registration_prepare_v1(
 'global',ARRAY[]::text[],$1::jsonb,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9::oid,$10)`
	if err := tx.QueryRow(ctx, query, owners, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, proposal.payload,
		population, budget.RemainingRows(), budget.RemainingReads(), e.runtimeOID, e.runtimeName).Scan(&held); err != nil {
		return nil, nil, registrationIssuerSQLFailure(err)
	}
	if held.EntryAt.IsZero() || held.Rows < 1 || held.Reads < 1 {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, held.Rows, held.Reads); err != nil {
		return nil, nil, err
	}
	tuple := registration.input.Tuple
	tuple.Object = registration.catalog.identity.ObjectType + ":" + registration.row.ObjectID
	root := domain.ResourceRef{Type: registration.row.ObjectType, ID: registration.row.ObjectID}
	if held.Program.Tuple != tuple || recipients.topology.root != root {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	program := held.Program.registrationSemanticProgram
	flags, err := classifyRegistrationProgram(root, tuple, program)
	if err != nil {
		return nil, nil, err
	}
	if flags == 0 {
		return nil, nil, kaname.ErrAuthorityClassificationChanged
	}
	custody, err := recipients.confirmWithdrawalCustody(tuple, program)
	if err != nil {
		return nil, nil, err
	}
	if e.repo.fullContract != nil {
		if err := e.repo.fullContract.profile.ConfirmPublication(ctx, tx); err != nil {
			return nil, nil, err
		}
	}
	writer := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: held.EntryAt.UTC()}}
	if err := lifetime.prepare(writer); err != nil {
		return nil, nil, err
	}
	// The SQL entry compared the issuer population before prewait could create
	// write epochs. Only exact issuer witnesses are rechecked after prewait.
	proposal.prepared, issuer.proposal, issuer.writer = writer, proposal, writer
	recipients.withdrawalCustody = custody
	return &ordinaryRegistrationSeat{issuer: issuer, recipients: recipients, tuple: tuple, program: program}, writer, ctx.Err()
}

func (s *ordinaryRegistrationSeat) recheck(ctx context.Context, w *authorityWriteTx, proposal *resourceDecisionProposal) error {
	if err := s.issuer.recheck(ctx, proposal, w); err != nil {
		return err
	}
	return s.recipients.holdProjections(ctx, proposal, w, s.program)
}

func (s *ordinaryRegistrationSeat) finalize(ctx context.Context, w *authorityWriteTx, proposal *resourceDecisionProposal) error {
	source := s.issuer.stage.source
	lifetime, budget := source.lifetime, source.budget
	if s.issuer.proposal != proposal || s.issuer.writer != w || !s.issuer.rechecked || s.recipients.heldBy != w ||
		proposal == nil || proposal.lifetime != lifetime || proposal.prepared != w || !lifetime.beforeDecision(w) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return err
	}
	var held struct {
		At    time.Time `json:"at"`
		Rows  int       `json:"rows"`
		Reads int       `json:"reads"`
	}
	const query = `SELECT kaname._authority_ordinary_registration_clock_v1($1::jsonb,$2,$3)`
	if err := w.tx.QueryRow(ctx, query, proposal.intent, budget.RemainingRows(), budget.RemainingReads()).Scan(&held); err != nil {
		return registrationIssuerSQLFailure(err)
	}
	if held.At.IsZero() || held.Rows < 1 || held.Reads < 1 {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, held.Rows, held.Reads); err != nil {
		return err
	}
	w.fence.decisionAt = held.At.UTC()
	if err := lifetime.bind(w); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *ordinaryRegistrationSeat) authorizeAndApply(ctx context.Context, gate *authzguard.RelationWriteGate,
	w *authorityWriteTx, proposal *resourceDecisionProposal,
) (kaname.ResourceDecisionResult, error) {
	var empty kaname.ResourceDecisionResult
	stage := s.issuer.stage
	lifetime, budget := stage.source.lifetime, stage.source.budget
	if proposal == nil || s.issuer.proposal != proposal || s.issuer.writer != w ||
		proposal.prepared != w || proposal.lifetime != lifetime || !lifetime.valid(w, lifetime.bundle) {
		return empty, kaname.ErrSourceUnconfirmed
	}
	work := granteffect.NewProofBudget()
	var initial *registrationInitialPoint
	if stage.installation.scoped {
		initial = stage.installation.initial
	}
	effects, err := s.recipients.compileRegistrationEffects(ctx, w, s.tuple, s.program, work, initial)
	if err != nil {
		return empty, err
	}
	if err := s.issuer.require(ctx, gate, proposal, w, work, effects, s.program); err != nil {
		if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
			return empty, iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
		}
		return empty, err
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return empty, err
	}
	var applied struct {
		DecisionAt time.Time                     `json:"decision_at"`
		Result     kaname.ResourceDecisionResult `json:"result"`
		Rows       int                           `json:"rows"`
		Reads      int                           `json:"reads"`
	}
	const query = `SELECT kaname.authority_resource_ordinary_registration_apply_v1($1::jsonb,$2::timestamptz,$3,$4,$5)`
	if err := w.tx.QueryRow(ctx, query, proposal.intent, lifetime.at, s.issuer.plan.request.actor.ID,
		budget.RemainingRows(), budget.RemainingReads()).Scan(&applied); err != nil {
		return empty, registrationIssuerSQLFailure(err)
	}
	if !applied.DecisionAt.Equal(lifetime.at) || applied.Result.CatalogType != stage.registration.row.ObjectType ||
		applied.Rows < 1 || applied.Reads < 1 {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, applied.Rows, applied.Reads); err != nil {
		return empty, err
	}
	return applied.Result, ctx.Err()
}
