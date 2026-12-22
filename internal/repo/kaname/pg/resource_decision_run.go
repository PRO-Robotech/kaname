// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	errRouteFirstRegistration    = errors.New("resource first registration requires the enrolled connection")
	errRoutePublication          = errors.New("resource publication requires the enrolled connection")
	errRouteOrdinaryRegistration = errors.New("resource registration expansion requires the enrolled connection")
)

type resourceDecisionSeat uint8

const (
	resourceRuntimeSeat resourceDecisionSeat = iota
	resourceInitialSeat
	resourcePublicationSeat
	resourceOrdinarySeat
)

// RunResourceDecision принимает только значение намерения. Lease принадлежит
// одной попытке: её RR, RC и Commit используют одно соединение. После rollback
// lease возвращается в pool до restage; ни gate, ни тело не открывают вторую TX.
func (r *ResourceDecisionRunner) RunResourceDecision(ctx context.Context, input kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, error) {
	if err := ctx.Err(); err != nil {
		return kaname.ResourceDecisionResult{}, err
	}
	if r == nil || r.repo == nil || r.repo.master == nil || r.bundle == nil || r.gate == nil || r.facts == nil {
		return kaname.ResourceDecisionResult{}, kaname.ErrSourceUnconfirmed
	}
	if err := r.bundle.Validate(); err != nil {
		return kaname.ResourceDecisionResult{}, err
	}
	in := input.Snapshot()
	switch in.Action {
	case kaname.ResourceDecisionRegister, kaname.ResourceDecisionUnregister, kaname.ResourceDecisionPublish, kaname.ResourceDecisionUnpublish, kaname.ResourceDecisionRecordRefusal:
	default:
		return kaname.ResourceDecisionResult{}, kaname.ErrInvalidAuthorityFencePlan
	}
	protected := len(in.InitialAccessLabels) != 0
	if protected && (in.Action != kaname.ResourceDecisionRegister || !r.CanRegisterInitialAccessLabels()) {
		return kaname.ResourceDecisionResult{}, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Protected accessLabels writer unavailable")
	}
	enrolled := *r
	enrolled.repo = r.firstRegistration
	// Исторический отказный audit не пишет событие от непроверенного module peer.
	if in.Action == kaname.ResourceDecisionRecordRefusal {
		if _, _, verified := authzguard.ModuleActor(ctx); !verified {
			return kaname.ResourceDecisionResult{}, nil
		}
	}
	budget := &relverdict.AdministrativeReadBudget{}
	return runResourceAttempts(ctx, func() (kaname.ResourceDecisionResult, error) {
		if protected {
			return enrolled.runResourceDecisionOnPool(ctx, in, budget, resourceInitialSeat)
		}
		result, err := r.runResourceDecisionOnPool(ctx, in, budget, resourceRuntimeSeat)
		var route *resourceAttemptError
		if errors.As(err, &route) && route.cleanup == nil {
			switch route.cause {
			case errRouteFirstRegistration:
				return enrolled.runResourceDecisionOnPool(ctx, in, budget, resourceInitialSeat)
			case errRoutePublication:
				publication := *r
				publication.repo = r.publicationExecutor.repo
				return publication.runResourceDecisionOnPool(ctx, in, budget, resourcePublicationSeat)
			case errRouteOrdinaryRegistration:
				if r.publicationExecutor == nil {
					return result, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Registration Grant writer unavailable")
				}
				ordinary := *r
				ordinary.repo = r.publicationExecutor.repo
				return ordinary.runResourceDecisionOnPool(ctx, in, budget, resourceOrdinarySeat)
			}
		}
		return result, err
	})
}

func (r *ResourceDecisionRunner) runResourceDecisionOnPool(ctx context.Context, in kaname.ResourceDecisionIntent, budget *relverdict.AdministrativeReadBudget, seat resourceDecisionSeat) (kaname.ResourceDecisionResult, error) {
	lease, err := r.repo.master.Acquire(ctx)
	if err != nil {
		return kaname.ResourceDecisionResult{}, resourceOpenError(ctx, err)
	}
	defer lease.Release()
	// Each attempt releases its lease after bounded transaction cleanup,
	// including an RR classification that transfers to the enrolled login.
	return r.runResourceDecisionOnce(ctx, lease.Conn(), in, budget, seat)
}

// Никакая ветвь после Begin не покидает функцию до bounded rollback либо
// успешного Commit. Маркер retry создаётся лишь после фактической очистки.
func (r *ResourceDecisionRunner) runResourceDecisionOnce(ctx context.Context, conn *pgx.Conn, in kaname.ResourceDecisionIntent, budget *relverdict.AdministrativeReadBudget, seat resourceDecisionSeat) (result kaname.ResourceDecisionResult, err error) {
	lifetime, err := newResourceAttemptLifetime(conn, r.bundle)
	if err != nil {
		return result, err
	}
	var active pgx.Tx
	commitStarted := false
	defer func() {
		lifetime.close()
		if active == nil {
			return
		}
		cleanup := rollbackResourceAttempt(ctx, active)
		if err == nil {
			err = cleanup
		} else if in.Action == kaname.ResourceDecisionRegister {
			err = resourceRegistrationAttemptFailure(err, cleanup, commitStarted)
		} else {
			err = resourceFailedAttempt(err, cleanup, commitStarted)
		}
		if err != nil {
			result = kaname.ResourceDecisionResult{}
		}
	}()

	rr, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, resourceFailedAttempt(resourceOpenError(ctx, err), nil, false)
	}
	active = rr
	if budget == nil {
		return result, kaname.ErrSourceUnconfirmed
	}
	var module resourceModuleIdentity
	var registration *resourceRegistrationStage
	var refusal *resourceRefusalPreparation
	var parents *resourceParentCapture
	var source *resourceSourceCapture
	var footprint resourceFenceFootprint
	var publication *resourcePublicationGrant
	if in.Action == kaname.ResourceDecisionRecordRefusal {
		source, err = newResourceSourceCapture(rr, budget, lifetime)
		if err != nil {
			return result, err
		}
		parents, err = newResourceParentCapture(rr, source)
		if err != nil {
			return result, err
		}
		refusal, err = prepareResourceRefusal(ctx, parents, in)
		if err != nil {
			return result, err
		}
		// Отказ не является новой регистрацией. Неизвестный объект допускает только
		// audit-only GLOBAL manifest; он не даёт права менять authority rows.
		footprint = resourceFenceFootprint{plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
	} else {
		module, err = resourceIdentityFromGate(ctx, r.gate)
		if err != nil {
			return result, err
		}
		registration, err = r.stageRegistration(ctx, rr, lifetime, module, in, budget)
		if err != nil {
			return result, err
		}
		parents, source, footprint = registration.registration.parents, registration.source, registration.footprint
	}
	if in.Action == kaname.ResourceDecisionPublish {
		positive, err := registration.registration.publicationExpansion()
		if err != nil {
			return result, err
		}
		executor := r.publicationExecutor
		if positive {
			if executor == nil {
				return result, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Publication Grant writer unavailable")
			}
			if seat != resourcePublicationSeat || r.repo != executor.repo {
				return result, errRoutePublication
			}
			publication, err = registration.capturePublicationGrant(ctx, r.repo)
			if err != nil {
				return result, err
			}
			footprint = registration.footprint
		} else if seat == resourcePublicationSeat {
			return result, kaname.ErrAuthorityClassificationChanged
		}
	}
	enrolled := in.Action == kaname.ResourceDecisionRegister && seat == resourceInitialSeat
	if in.Action == kaname.ResourceDecisionRegister && len(in.InitialAccessLabels) == 0 && r.firstRegistration != nil &&
		seat != resourceOrdinarySeat {
		// Use the runtime capture only to choose a pool. The enrolled attempt
		// builds and holds its own complete census on its single connection.
		first := registration.registration.hasInitialRegistrationShape()
		if first && !enrolled {
			entries := source.entries
			source.entries = maps.Clone(entries)
			err := registration.registration.captureAbsentInitialRegistration(ctx)
			source.entries = entries
			if err == nil {
				return result, errRouteFirstRegistration
			}
			if !errors.Is(err, errInitialRegistrationAlreadySeen) {
				return result, err
			}
		}
		if !first && enrolled {
			return result, kaname.ErrAuthorityClassificationChanged
		}
	}
	var proposal *resourceDecisionProposal
	var initial *initialRegistrationDecision
	var recipients *ordinaryRegistrationRecipients
	var issuer *ordinaryRegistrationIssuer
	switch {
	case refusal != nil:
		proposal, err = makeResourceRefusalProposal(in, parents, footprint, refusal)
	case enrolled:
		proposal, initial, err = registration.prepareInitialRegistrationDecision(ctx, r.repo)
		if errors.Is(err, errInitialRegistrationAlreadySeen) {
			if len(in.InitialAccessLabels) == 0 {
				return result, kaname.ErrAuthorityClassificationChanged
			}
			return result, kaname.ErrSourceUnconfirmed
		}
		footprint = registration.footprint
	case seat == resourceOrdinarySeat:
		proposal, recipients, issuer, err = registration.prepareOrdinaryRegistrationProposal(ctx, r.repo)
		footprint = registration.footprint
	default:
		proposal, err = makeResourceRegistrationProposal(in, parents, footprint, registration)
	}
	if err != nil {
		return result, err
	}
	if err = source.seal(); err != nil {
		return result, err
	}
	if err = rollbackResourceAttempt(ctx, rr); err != nil {
		return result, err
	}
	active = nil
	if err = ctx.Err(); err != nil {
		return result, err
	}

	rc, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return result, resourceFailedAttempt(resourceOpenError(ctx, err), nil, false)
	}
	active = rc
	var writer *authorityWriteTx
	var ordinary *ordinaryRegistrationSeat
	switch {
	case publication != nil:
		writer, err = r.publicationExecutor.prepare(ctx, rc, publication, proposal, footprint)
	case initial != nil:
		writer, err = r.enterEnrolledFirstRegistration(ctx, rc, lifetime, footprint, proposal, budget)
	case seat == resourceOrdinarySeat:
		ordinary, writer, err = r.publicationExecutor.prepareOrdinaryRegistration(ctx, rc, proposal, registration, recipients, issuer)
	default:
		writer, err = r.enterResource(ctx, rc, lifetime, footprint)
	}
	if err != nil {
		return result, err
	}
	// Сервер создаёт private manifest сам; JSON proposal не считается proof.
	// Все блокирующие шаги выполняются здесь до source recheck/final clock.
	if initial == nil && publication == nil && ordinary == nil {
		if err = proposal.prewait(ctx, writer, budget); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "42501" {
				switch pgErr.ConstraintName {
				case "resource_registration_initial_grant_required":
					return result, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Initial resource registration Grant writer unavailable or source unconfirmed")
				case "resource_ordinary_registration_grant_required":
					if in.Action == kaname.ResourceDecisionRegister && seat == resourceRuntimeSeat {
						return result, errRouteOrdinaryRegistration
					}
				}
			}
			return result, err
		}
	}
	if err = source.recheck(ctx, writer); err != nil {
		return result, err
	}
	if err = proposal.recheckCatalogs(ctx, writer, parents); err != nil {
		return result, err
	}
	// An audit-only refusal is still recorded, even for an unknown target.
	if in.Action != kaname.ResourceDecisionRecordRefusal {
		if err = writer.requireActiveRegistration(ctx, footprint, authzguard.PermissionDenied()); err != nil {
			return result, err
		}
	}
	if initial != nil {
		if err = initial.issuer.recheck(ctx, proposal, writer); err != nil {
			return result, err
		}
		if err = initial.holdGrantProjections(ctx, proposal, writer); err != nil {
			return result, err
		}
	}
	if publication != nil {
		if err = publication.recheck(ctx, writer); err != nil {
			return result, err
		}
		err = publication.finalize(ctx, writer, proposal)
	} else if ordinary != nil {
		if err = ordinary.recheck(ctx, writer, proposal); err != nil {
			return result, err
		}
		err = ordinary.finalize(ctx, writer, proposal)
	} else {
		err = proposal.finalize(ctx, writer, lifetime, budget)
	}
	if err != nil {
		return result, registration.finalAuthorityError(err)
	}
	decision := &resourceDecisionTx{Tx: rc, lifetime: lifetime, owner: writer}
	if registration != nil && initial == nil && ordinary == nil {
		if err = registration.authorize(ctx, r.gate, writer); err != nil {
			return result, err
		}
	}
	switch {
	case publication != nil:
		if err = publication.require(ctx, writer); err != nil {
			return result, err
		}
		result, err = publication.apply(ctx, writer, proposal)
	case initial != nil:
		result, err = initial.authorizeAndApply(ctx, r.gate, registration, proposal, writer, budget)
	case ordinary != nil:
		result, err = ordinary.authorizeAndApply(ctx, r.gate, writer, proposal)
	case in.Action == kaname.ResourceDecisionRegister:
		result, err = registration.registration.applyRegister(ctx, decision)
	case in.Action == kaname.ResourceDecisionUnregister:
		result, err = registration.unregistration.apply(ctx, decision)
	case in.Action == kaname.ResourceDecisionPublish || in.Action == kaname.ResourceDecisionUnpublish:
		result, err = registration.registration.applyPublication(ctx, decision)
	case in.Action == kaname.ResourceDecisionRecordRefusal:
		result, err = refusal.apply(ctx, decision)
	}
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	commitStarted = true
	if err = decision.Commit(ctx); err != nil {
		return result, err
	}
	active = nil
	return result, nil
}

func (s *resourceRegistrationStage) prepareOrdinaryRegistrationProposal(ctx context.Context, repo *Repository) (
	*resourceDecisionProposal, *ordinaryRegistrationRecipients, *ordinaryRegistrationIssuer, error,
) {
	if s == nil || s.registration == nil || s.registration.footprint == nil ||
		s.registration.input.Action != kaname.ResourceDecisionRegister || len(s.registration.input.InitialAccessLabels) != 0 {
		return nil, nil, nil, kaname.ErrSourceUnconfirmed
	}
	s.registration.footprint.global = true
	var err error
	s.footprint, err = s.registration.footprint.classified()
	if err != nil {
		return nil, nil, nil, err
	}
	parents := s.registration.parents
	// Keep the direct SQL ABI confined to its original physical capture kinds.
	// The complete recipient and issuer census is rechecked separately under RC.
	envelope, _, err := makeResourceRegistrationEnvelope(s.registration.input, parents, s.footprint, s)
	if err != nil {
		return nil, nil, nil, err
	}
	recipients, err := s.registration.captureOrdinaryRegistrationRecipients(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	issuer, err := s.captureOrdinaryRegistrationIssuer(ctx, repo, recipients)
	if err != nil {
		return nil, nil, nil, err
	}
	catalogs := slices.Sorted(maps.Keys(parents.catalogs))
	proposal, err := finishResourceDecisionProposal(envelope, s.source.lifetime, catalogs)
	return proposal, recipients, issuer, err
}

func rollbackResourceAttempt(ctx context.Context, tx pgx.Tx) error {
	if tx == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := tx.Rollback(cleanup)
	if errors.Is(err, pgx.ErrTxClosed) {
		return nil
	}
	return err
}

// Checker использует ровно эту RC TX и окончательное время. Исходный gate
// сохраняет roster; чужие carrier accounts не превращаются в installation scope.
func (s *resourceRegistrationStage) authorize(ctx context.Context, gate *authzguard.RelationWriteGate, writer *authorityWriteTx) error {
	_, err := s.authorizeRegistration(ctx, gate, writer, false)
	return err
}

func (s *resourceRegistrationStage) authorizeRegistration(ctx context.Context, gate *authzguard.RelationWriteGate, writer *authorityWriteTx, first bool) (bool, error) {
	if s == nil || s.native == nil || s.installation == nil || gate == nil || !s.source.lifetime.valid(writer, s.source.lifetime.bundle) || len(s.footprint.registration) == 0 {
		return false, kaname.ErrSourceUnconfirmed
	}
	writer.nativeRead = &protectedNativeRead{boundary: s.native.boundary, budget: s.native.budget}
	checker := &resourceRegistrationChecker{capture: s.installation, writer: writer,
		native: newLiveAdministrativeChecker(writer, s.source.lifetime.bundle), at: writer.fence.decisionAt}
	if first && s.installation.scoped {
		checker.point = s.installation.initial
	}
	bound := gate.BindRelationChecker(checker)
	for _, account := range s.footprint.registration {
		if err := bound.AuthorizeAccount(ctx, string(account)); err != nil {
			return false, err
		}
	}
	return checker.scoped, ctx.Err()
}

var _ kaname.ResourceDecisionRunner = (*ResourceDecisionRunner)(nil)

// Ошибка открытия сохраняет context и исходный driver cause для диагностики,
// а публичная граница получает существующий SQLSTATE/Unavailable sentinel.
func resourceOpenError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if canceled := ctx.Err(); canceled != nil {
		return errors.Join(canceled, err)
	}
	return errors.Join(wrapPgErr(err, "", ""), err)
}
