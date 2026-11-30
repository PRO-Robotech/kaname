// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type PrivateRegistrationProbeTrace struct {
	Stage                            string
	FinalSQLState                    string
	FinalConstraint                  string
	BackendPID                       uint32
	RRClosed                         bool
	TypedRCEntered                   bool
	Finalized                        bool
	RefusalIdentityVerified          bool
	Authorized                       bool
	BodyExecuted                     bool
	Committed                        bool
	DirectCaptureKinds               []int
	RootParentEdgeRows               int
	FirstRegistrationAbsenceReads    int
	FirstRegistrationScopeCounts     []int
	FirstRegistrationScopeBindings   []string
	FirstRegistrationNamedCount      *int
	FirstRegistrationHeldDefinitions int
	FirstRegistrationApplySources    *int
	FirstRegistrationLabelReceipt    json.RawMessage
	FirstRegistrationBindingGrants   []PrivateRegistrationBindingGrant
	FirstRegistrationOwner           domain.Subject
	FirstRegistrationOwnerEffects    int
	FirstRegistrationLedgerHolders   []PrivateRegistrationLedgerHolder
	FirstRegistrationTopologyHeld    bool
	FirstRegistrationHolderReceipt   json.RawMessage
	FirstRegistrationRelationCustody json.RawMessage
	FirstRegistrationClusterAdmins   []PrivateRegistrationClusterAdmin
	FirstRegistrationScopeRelations  []PrivateRegistrationScopeRelation
	FirstRegistrationRoleProjections map[domain.RoleID]bool
	FirstRegistrationRoleCustody     json.RawMessage
	FirstRegistrationIssuerRR        *PrivateRegistrationIssuerRR
	FirstRegistrationIssuerReceipt   json.RawMessage
	FirstRegistrationIssuerNewEpoch  bool
	FirstRegistrationIssuerRechecked bool
	FirstRegistrationGrantPending    bool
}

type PrivateRegistrationIssuerRR struct {
	Actor        domain.Subject
	Questions    []domain.MembershipTuple
	Epochs       json.RawMessage
	Population   json.RawMessage
	ReceiptCount int
}

type PrivateRegistrationLedgerHolder struct {
	Tuple     domain.MembershipTuple
	Member    domain.ResourceRef
	Binding   domain.AccessBindingID
	Role      domain.RoleID
	Recipient domain.Subject
}

type PrivateRegistrationClusterAdmin struct {
	SourceID  string
	Recipient domain.Subject
	ExpiresAt *time.Time
	Folded    bool
	Effects   int
}

type PrivateRegistrationScopeRelation struct {
	Binding   domain.AccessBindingID
	Recipient domain.Subject
	Relation  string
	ExpiresAt *time.Time
	Folded    bool
	Effects   int
}

type PrivateRegistrationBindingGrant struct {
	Binding           string
	Role              domain.RoleID
	Recipient         domain.Subject
	AuthoredCount     int
	MaterializedCount int
	ExpiresAt         *time.Time
	Pending           bool
	ProjectionPending bool
}

type privateRegistrationScopeCheck uint8

const (
	skipPrivateRegistrationScopeCheck privateRegistrationScopeCheck = iota
	confirmPrivateRegistrationScope
	omitPrivateRegistrationProjectWitness
	confirmPrivateRegistrationNamed
	omitPrivateRegistrationNamedWitness
	confirmPrivateRegistrationBindingGrants
	omitPrivateRegistrationTopology
	stalePrivateRegistrationTopology
	omitPrivateRegistrationHolderAxis
	stalePrivateRegistrationHolderGeneration
	stalePrivateRegistrationIssuerPopulation
	localPrivateRegistrationIssuerPopulation
	stalePrivateRegistrationIssuerEpoch
	stalePrivateRegistrationProducerReceipt
	confirmPrivateRegistrationCombinedHolds
	omitPrivateRegistrationCombinedHolderAxis
	omitPrivateRegistrationCombinedRoles
	omitPrivateRegistrationRelationSubject
	mixPrivateRegistrationRelationSubject
	mixPrivateRegistrationRelationScope
	confirmRuntimeRegistrationCombinedHolds
	omitRuntimeRegistrationCombinedRoles
	confirmEnrolledFirstRegistrationPending
	omitEnrolledFirstRegistrationProducer
	checkEnrolledFirstRegistrationGrant
)

// Только test build и только private compiler component. Этот вход не вызывает
// public constructor, не меняет readiness и не предоставляет runtime EXECUTE
// на private SQL. Repo обязан принадлежать настоящему migration owner; DB ACL
// проверяет это при вызове direct_prepare. Gate/authority/manifest настоящие.
func ProbePrivateRegistration(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	return probePrivateRegistration(ctx, repo, bundle, gate, in, skipPrivateRegistrationScopeCheck, nil)
}

func ProbePrivateFirstRegistrationAbsence(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	return probePrivateRegistration(ctx, repo, bundle, gate, in, confirmPrivateRegistrationScope, nil)
}

func ProbePrivateFirstRegistrationWithMissingProjectWitness(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	return probePrivateRegistration(ctx, repo, bundle, gate, in, omitPrivateRegistrationProjectWitness, nil)
}

func ProbePrivateFirstRegistrationNamed(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, withWitness bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := confirmPrivateRegistrationNamed
	if !withWitness {
		mode = omitPrivateRegistrationNamedWitness
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

func ProbePrivateFirstRegistrationBindingGrants(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, observeHolds func(uint32)) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	return probePrivateRegistration(ctx, repo, bundle, gate, in, confirmPrivateRegistrationBindingGrants, observeHolds)
}

func ProbePrivateFirstRegistrationCombinedHolds(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, omitted string) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	var mode privateRegistrationScopeCheck
	switch omitted {
	case "":
		mode = confirmPrivateRegistrationCombinedHolds
	case "holders":
		mode = omitPrivateRegistrationCombinedHolderAxis
	case "roles":
		mode = omitPrivateRegistrationCombinedRoles
	case "omit relation subject":
		mode = omitPrivateRegistrationRelationSubject
	case "mix relation subject":
		mode = mixPrivateRegistrationRelationSubject
	case "mix relation scope":
		mode = mixPrivateRegistrationRelationScope
	default:
		return kaname.ResourceDecisionResult{}, PrivateRegistrationProbeTrace{}, kaname.ErrSourceUnconfirmed
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

// ProbeRuntimeFirstRegistrationCombinedHolds uses the ordinary runtime login
// and stops at the public SQL finalizer, before any owner-only inspection.
func ProbeRuntimeFirstRegistrationCombinedHolds(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, omitRoles bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := confirmRuntimeRegistrationCombinedHolds
	if omitRoles {
		mode = omitRuntimeRegistrationCombinedRoles
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

// Exercises the real enrolled login and the deferred completion guard.
func ProbeEnrolledFirstRegistrationPending(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, omitProducer bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := confirmEnrolledFirstRegistrationPending
	if omitProducer {
		mode = omitEnrolledFirstRegistrationProducer
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

func ProbeEnrolledFirstRegistrationGrantCheck(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	return probePrivateRegistration(ctx, repo, bundle, gate, in, checkEnrolledFirstRegistrationGrant, nil)
}

func ProbePrivateFirstRegistrationInvalidIssuer(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, local bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := stalePrivateRegistrationIssuerPopulation
	if local {
		mode = localPrivateRegistrationIssuerPopulation
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

// Change only an RR observation after the genuine GLOBAL prepare succeeded.
func ProbePrivateFirstRegistrationStaleIssuerWitness(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, producer bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := stalePrivateRegistrationIssuerEpoch
	if producer {
		mode = stalePrivateRegistrationProducerReceipt
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

// Exercise the private SQL reader with one empty predicate omitted or one stale
// singleton generation. All other evidence and writer setup use the normal path.
func ProbePrivateFirstRegistrationInvalidTopology(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, omit bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := stalePrivateRegistrationTopology
	if omit {
		mode = omitPrivateRegistrationTopology
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

func ProbePrivateFirstRegistrationInvalidHolders(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, omitAxis bool) (kaname.ResourceDecisionResult, PrivateRegistrationProbeTrace, error) {
	mode := stalePrivateRegistrationHolderGeneration
	if omitAxis {
		mode = omitPrivateRegistrationHolderAxis
	}
	return probePrivateRegistration(ctx, repo, bundle, gate, in, mode, nil)
}

func omitInitialRegistrationProbeSource(proposal *resourceDecisionProposal, mode privateRegistrationScopeCheck) error {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(proposal.payload, &envelope); err != nil {
		return err
	}
	var holds map[string]json.RawMessage
	if err := json.Unmarshal(envelope["initial_source_holds"], &holds); err != nil {
		return err
	}
	switch mode {
	case omitPrivateRegistrationCombinedHolderAxis:
		delete(holds, "holders")
	case omitPrivateRegistrationRelationSubject, mixPrivateRegistrationRelationSubject, mixPrivateRegistrationRelationScope:
		var relations initialRegistrationRelationHoldSources
		if err := json.Unmarshal(holds["relations"], &relations); err != nil {
			return err
		}
		if len(relations.Subjects) == 0 || len(relations.Scopes) != 4 {
			return kaname.ErrSourceUnconfirmed
		}
		switch mode {
		case omitPrivateRegistrationRelationSubject:
			relations.Subjects = relations.Subjects[1:]
		case mixPrivateRegistrationRelationSubject:
			relations.Subjects[0].Kind = resourceSourceBinding
		case mixPrivateRegistrationRelationScope:
			relations.Scopes[0], relations.Scopes[1] = relations.Scopes[1], relations.Scopes[0]
		}
		raw, err := json.Marshal(relations)
		if err != nil {
			return err
		}
		holds["relations"] = raw
	case omitPrivateRegistrationCombinedRoles, omitRuntimeRegistrationCombinedRoles:
		var roles initialRegistrationRoleHoldSources
		if err := json.Unmarshal(holds["roles"], &roles); err != nil {
			return err
		}
		roles.Roles = [][]resourceProposalSource{}
		var err error
		holds["roles"], err = json.Marshal(roles)
		if err != nil {
			return err
		}
	}
	var err error
	envelope["initial_source_holds"], err = json.Marshal(holds)
	if err != nil {
		return err
	}
	proposal.payload, err = json.Marshal(envelope)
	return err
}

func probePrivateRegistration(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, gate *authzguard.RelationWriteGate, in kaname.ResourceDecisionIntent, scopeCheck privateRegistrationScopeCheck, observeHolds func(uint32)) (result kaname.ResourceDecisionResult, trace PrivateRegistrationProbeTrace, err error) {
	checkFirstAbsence := scopeCheck != skipPrivateRegistrationScopeCheck
	runtimeLogin := scopeCheck == confirmRuntimeRegistrationCombinedHolds || scopeCheck == omitRuntimeRegistrationCombinedRoles
	enrolledLogin := scopeCheck == confirmEnrolledFirstRegistrationPending || scopeCheck == omitEnrolledFirstRegistrationProducer || scopeCheck == checkEnrolledFirstRegistrationGrant
	alteredCombinedHolds := scopeCheck == omitPrivateRegistrationCombinedHolderAxis || scopeCheck == omitPrivateRegistrationCombinedRoles ||
		scopeCheck == omitRuntimeRegistrationCombinedRoles || scopeCheck == omitPrivateRegistrationRelationSubject ||
		scopeCheck == mixPrivateRegistrationRelationSubject || scopeCheck == mixPrivateRegistrationRelationScope
	withCombinedHolds := scopeCheck == confirmPrivateRegistrationCombinedHolds || alteredCombinedHolds || runtimeLogin || enrolledLogin
	withIssuer := withCombinedHolds || scopeCheck == confirmPrivateRegistrationBindingGrants || scopeCheck == stalePrivateRegistrationIssuerPopulation || scopeCheck == localPrivateRegistrationIssuerPopulation ||
		scopeCheck == stalePrivateRegistrationIssuerEpoch || scopeCheck == stalePrivateRegistrationProducerReceipt
	withHolders := withIssuer || scopeCheck == omitPrivateRegistrationHolderAxis || scopeCheck == stalePrivateRegistrationHolderGeneration
	withTopology := withHolders || scopeCheck == omitPrivateRegistrationTopology || scopeCheck == stalePrivateRegistrationTopology
	trace.Stage = "validate"
	trace.RootParentEdgeRows = -1
	if repo == nil || repo.master == nil || gate == nil || (in.Action != kaname.ResourceDecisionRegister && in.Action != kaname.ResourceDecisionUnregister && in.Action != kaname.ResourceDecisionRecordRefusal) {
		return result, trace, kaname.ErrSourceUnconfirmed
	}
	if err = bundle.Validate(); err != nil {
		return result, trace, err
	}
	if err = validateResourceRegistrationModel(bundle); err != nil {
		return result, trace, err
	}
	var halves catalog.Halves
	if err = json.Unmarshal(bundle.CanonicalCatalog(), &halves); err != nil {
		return result, trace, err
	}
	facts, err := catalog.NewFacts(halves)
	if err != nil {
		return result, trace, err
	}
	r := &ResourceDecisionRunner{repo: repo, bundle: bundle, gate: gate, facts: facts}
	lease, err := repo.master.Acquire(ctx)
	if err != nil {
		return result, trace, err
	}
	defer lease.Release()
	trace.BackendPID = lease.Conn().PgConn().PID()
	lifetime, err := newResourceAttemptLifetime(lease.Conn(), bundle)
	if err != nil {
		return result, trace, err
	}
	var active pgx.Tx
	commitStarted := false
	defer func() {
		lifetime.close()
		if active != nil {
			cleanup := rollbackResourceAttempt(ctx, active)
			if err == nil {
				err = cleanup
			} else {
				err = resourceFailedAttempt(err, cleanup, commitStarted)
			}
		}
		if err != nil {
			result = kaname.ResourceDecisionResult{}
			err = fmt.Errorf("private registration %s: %w", trace.Stage, err)
		}
	}()
	trace.Stage = "RR capture"
	rr, err := lease.Conn().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, trace, err
	}
	active = rr
	budget := &relverdict.AdministrativeReadBudget{}
	var registration *resourceRegistrationStage
	var refusal *resourceRefusalPreparation
	var parents *resourceParentCapture
	var source *resourceSourceCapture
	var footprint resourceFenceFootprint
	var proposal *resourceDecisionProposal
	var receipt *resourceProposalSource
	var receiptRows []resourceSourceRow
	var bindingCensus *initialRegistrationBindingCensus
	var initialGrantCapture *initialRegistrationCapture
	var issuer *initialRegistrationIssuerCapture
	var grantDecision *initialRegistrationDecision
	var topology, holders []resourceProposalSource
	if in.Action == kaname.ResourceDecisionRecordRefusal {
		source, err = newResourceSourceCapture(rr, budget, lifetime)
		if err != nil {
			return result, trace, err
		}
		parents, err = newResourceParentCapture(rr, source)
		if err != nil {
			return result, trace, err
		}
		refusal, err = prepareResourceRefusal(ctx, parents, in.Snapshot())
		if err != nil {
			return result, trace, err
		}
		trace.RefusalIdentityVerified = true
		footprint = resourceFenceFootprint{plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
		proposal, err = makeResourceRefusalProposal(in.Snapshot(), parents, footprint, refusal)
	} else {
		module, identityErr := resourceIdentityFromGate(ctx, gate)
		if identityErr != nil {
			return result, trace, identityErr
		}
		registration, err = r.stageRegistration(ctx, rr, lifetime, module, in.Snapshot(), budget)
		if err != nil {
			return result, trace, err
		}
		parents, source, footprint = registration.registration.parents, registration.source, registration.footprint
		// Только наблюдение реально захваченных ключей; probe не создаёт rows.
		captureKinds := []resourceSourceKind{resourceSourceMirror, resourceSourceParentEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding, resourceSourcePointerFacts, resourceSourceRegistrationPointers, resourceSourceObjectReceipts, resourceSourceObjectRetirement}
		if in.Action == kaname.ResourceDecisionUnregister {
			captureKinds = []resourceSourceKind{resourceSourceMirror, resourceSourceParentEdges, resourceSourcePointerFacts, resourceSourceRegistrationPointers, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement, resourceSourceFactLedgerHolders}
		}
		for _, kind := range captureKinds {
			typ := registration.registration.catalog.identity.ObjectType
			if kind == resourceSourceMirror {
				typ = registration.registration.catalog.identity.Dotted
			}
			if captured, ok := source.entries[resourceSourceKey{kind: kind, typ: typ, id: registration.registration.row.ObjectID}]; ok {
				trace.DirectCaptureKinds = append(trace.DirectCaptureKinds, int(kind))
				if kind == resourceSourceParentEdges {
					trace.RootParentEdgeRows = len(captured)
				}
			}
		}
		var initial *initialRegistrationDecision
		if withCombinedHolds {
			trace.Stage = "RR first registration issuer"
			proposal, initial, err = registration.prepareInitialRegistrationDecision(ctx, repo)
			if err != nil {
				return result, trace, err
			}
			footprint = registration.footprint
			if alteredCombinedHolds {
				if err = omitInitialRegistrationProbeSource(proposal, scopeCheck); err != nil {
					return result, trace, err
				}
			}
		} else if checkFirstAbsence {
			if in.Action != kaname.ResourceDecisionRegister {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			if err = registration.registration.captureAbsentInitialRegistration(ctx); err != nil {
				return result, trace, err
			}
			// Kind 42 follows its separate owner-private ABI. The ordinary
			// prepare envelope still accepts only its original kinds.
			key := resourceSourceKey{kind: resourceSourceMetadataPolicyReceipt,
				typ: registration.registration.catalog.identity.Dotted, id: registration.registration.row.ObjectID}
			rows, found := source.entries[key]
			if !found {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			row := resourceSourceProposal(key, rows)
			receipt = &row
			receiptRows = rows
			delete(source.entries, key)
		}
		if initial == nil {
			proposal, err = makeResourceRegistrationProposal(in.Snapshot(), parents, footprint, registration)
		}
		if err == nil && withTopology {
			var captured *initialRegistrationCapture
			var grants initialRegistrationGrantEffects
			if initial != nil {
				captured, grants, issuer = initial.capture, initial.effects, initial.issuer
				grantDecision = initial
			} else {
				// The direct ABI does not include the extra role and ancestor
				// capture. Keep their exact RR values for the normal RC recheck.
				key := resourceSourceKey{kind: receipt.Kind, typ: receipt.Type, id: receipt.ID}
				source.entries[key] = receiptRows
				captured, err = registration.registration.captureInitialRegistrationLabels(ctx)
				if err != nil {
					return result, trace, err
				}
				topology, err = captured.topologySources()
				if err != nil {
					return result, trace, err
				}
				if withHolders {
					holders, err = captured.holderSources()
					if err != nil {
						return result, trace, err
					}
				}
				grants, err = captured.compileGrantEffects(ctx, granteffect.NewProofBudget())
				if err != nil {
					return result, trace, err
				}
			}
			bindingCensus = captured.initialRegistrationBindingCensus
			initialGrantCapture = captured
			if withIssuer {
				trace.Stage = "RR first registration issuer"
				if issuer == nil {
					issuer, err = captured.captureIssuerPolicy(ctx, repo)
					if err != nil {
						return result, trace, err
					}
				}
				population, err := issuer.population.json()
				if err != nil {
					return result, trace, err
				}
				observation := &PrivateRegistrationIssuerRR{Actor: issuer.producers.actor, Epochs: issuer.epochs,
					Population: population, ReceiptCount: len(issuer.producers.receipts)}
				for q := range issuer.native.questions {
					observation.Questions = append(observation.Questions, domain.MembershipTuple{
						User: q.subject, Relation: q.relation, Object: q.objectType + ":" + q.objectID,
					})
				}
				trace.FirstRegistrationIssuerRR = observation
				if initial == nil && scopeCheck != localPrivateRegistrationIssuerPopulation {
					registration.registration.footprint.global = true
					footprint, err = registration.registration.footprint.classified()
					if err != nil {
						return result, trace, err
					}
				}
				if scopeCheck == stalePrivateRegistrationIssuerPopulation {
					token := *issuer.population
					if token.generation == "1" {
						token.generation = "2"
					} else {
						token.generation = "1"
					}
					population, err = token.json()
					if err != nil {
						return result, trace, err
					}
				}
				if initial == nil {
					var envelope map[string]json.RawMessage
					if err = json.Unmarshal(proposal.payload, &envelope); err != nil {
						return result, trace, err
					}
					envelope["initial_issuer_population"] = population
					proposal.payload, err = json.Marshal(envelope)
					if err != nil {
						return result, trace, err
					}
				}
			}
			trace.FirstRegistrationOwner = captured.accountOwner.Recipient
			trace.FirstRegistrationOwnerEffects, _, _ = grants.accountOwner.Cost()
			for _, holder := range captured.ledgerHolders {
				trace.FirstRegistrationLedgerHolders = append(trace.FirstRegistrationLedgerHolders, PrivateRegistrationLedgerHolder{
					Tuple: holder.tuple, Member: holder.member, Binding: holder.binding.ID,
					Role: holder.role.ID, Recipient: holder.recipient,
				})
			}
			for _, grant := range grants.clusterAdmins {
				count, _, _ := grant.effects.Cost()
				trace.FirstRegistrationClusterAdmins = append(trace.FirstRegistrationClusterAdmins, PrivateRegistrationClusterAdmin{
					SourceID: grant.source.SourceID, Recipient: grant.source.Recipient, ExpiresAt: grant.expiresAt, Folded: grant.folded, Effects: count,
				})
			}
			for _, grant := range grants.scopeRelations {
				count, _, _ := grant.effects.Cost()
				trace.FirstRegistrationScopeRelations = append(trace.FirstRegistrationScopeRelations, PrivateRegistrationScopeRelation{
					Binding: grant.binding.ID, Recipient: grant.source.Recipient, Relation: grant.source.Relation,
					ExpiresAt: grant.binding.ExpiresAt, Folded: grant.folded, Effects: count,
				})
			}
			for _, grant := range grants.bindings {
				a, _, _ := grant.authored.Cost()
				m, _, _ := grant.materialized.Cost()
				trace.FirstRegistrationBindingGrants = append(trace.FirstRegistrationBindingGrants, PrivateRegistrationBindingGrant{
					Binding: grant.binding.SourceID, Role: grant.binding.Role.ID, Recipient: grant.binding.Recipient, AuthoredCount: a,
					MaterializedCount: m, ExpiresAt: grant.expiresAt, Pending: grant.pending,
					ProjectionPending: grant.projectionPending,
				})
			}
		} else if err == nil && checkFirstAbsence {
			// Same RR transaction and typed carrier checks as the initial-label
			// collector. Keep the additional kinds outside the direct ABI.
			bindingCensus, err = registration.registration.captureInitialRegistrationBindings(ctx)
			if err != nil {
				return result, trace, err
			}
		}
	}
	if err != nil {
		return result, trace, err
	}
	if err = source.seal(); err != nil {
		return result, trace, err
	}
	if err = rollbackResourceAttempt(ctx, rr); err != nil {
		return result, trace, err
	}
	active = nil
	trace.RRClosed = true
	trace.Stage = "typed RC entry"
	rc, err := lease.Conn().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return result, trace, err
	}
	active = rc
	var writer *authorityWriteTx
	if enrolledLogin {
		trace.Stage = "enrolled prewait"
		writer, err = r.enterEnrolledFirstRegistration(ctx, rc, lifetime, footprint, proposal, budget)
	} else {
		writer, err = r.enterResource(ctx, rc, lifetime, footprint)
	}
	if err != nil {
		return result, trace, err
	}
	trace.TypedRCEntered = true
	if enrolledLogin {
		trace.Stage = "enrolled current source and catalog"
		if err = source.recheck(ctx, writer); err != nil {
			return result, trace, err
		}
		if err = proposal.recheckCatalogs(ctx, writer, parents); err != nil {
			return result, trace, err
		}
		trace.Stage = "enrolled issuer recheck"
		if scopeCheck == omitEnrolledFirstRegistrationProducer {
			// Keep the Go census internally consistent and let the SQL owner
			// detect the missing active producer independently.
			if issuer.receiptCount == 0 {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			issuer.receiptCount--
			issuer.producers.receipts = issuer.producers.receipts[:issuer.receiptCount]
		}
		if err = issuer.recheck(ctx, proposal, writer); err != nil {
			return result, trace, err
		}
		trace.FirstRegistrationIssuerRechecked = true
		if scopeCheck == checkEnrolledFirstRegistrationGrant {
			trace.Stage = "enrolled Grant projections"
			if err := grantDecision.holdGrantProjections(ctx, proposal, writer); err != nil {
				return result, trace, err
			}
			trace.FirstRegistrationRoleProjections = grantDecision.projections
		}
		trace.Stage = "enrolled clock and Apply"
		if err = proposal.finalize(ctx, writer, lifetime, budget); err != nil {
			return result, trace, err
		}
		trace.FirstRegistrationGrantPending = true
		if scopeCheck == checkEnrolledFirstRegistrationGrant {
			trace.Stage = "enrolled checks Grant"
			if err := grantDecision.authorize(ctx, gate, registration, proposal, writer); err != nil {
				return result, trace, err
			}
			trace.Authorized = true
		} else {
			trace.Stage = "enrolled bound Grant sources"
			semantic, bindErr := issuer.bindForGrant(ctx, proposal, writer)
			if bindErr != nil {
				return result, trace, bindErr
			}
			population, bindErr := semantic.CapturedProducerPopulation(ctx, issuer.request.actor)
			if bindErr != nil {
				return result, trace, bindErr
			}
			if population == nil {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			if err := population.Validate(semantic, issuer.request.actor, lifetime.at); err != nil {
				return result, trace, err
			}
		}
		trace.Stage = "enrolled pending commit"
		commitStarted = true
		err = rc.Commit(ctx)
		trace.Committed = err == nil
		return result, trace, err
	}
	trace.Stage = "private direct prepare"
	if proposal.prepared != nil || !proposal.lifetime.beforeDecision(writer) || len(proposal.payload) == 0 {
		return result, trace, kaname.ErrSourceUnconfirmed
	}
	if withCombinedHolds {
		trace.Stage = "resource prewait with first registration source holds"
		if err = proposal.prewait(ctx, writer, budget); err != nil {
			return result, trace, err
		}
		if runtimeLogin {
			trace.Stage = "actual finalize"
			if err = proposal.finalize(ctx, writer, lifetime, budget); err != nil {
				var sqlErr *pgconn.PgError
				if errors.As(err, &sqlErr) {
					trace.FinalSQLState = sqlErr.Code
					trace.FinalConstraint = sqlErr.ConstraintName
				}
				return result, trace, registration.finalAuthorityError(err)
			}
			trace.Finalized = true
			return result, trace, kaname.ErrSourceUnconfirmed
		}
	} else {
		if err = chargeNativePolicyBudget(budget, 0, 1); err != nil {
			return result, trace, err
		}
		var rows, reads int
		prepareSQL := `SELECT logical_rows,logical_reads FROM kaname._authority_resource_registration_direct_prepare_v2($1::jsonb,$2,$3)`
		if in.Action == kaname.ResourceDecisionUnregister {
			trace.Stage = "private Unregister prepare"
			prepareSQL = `SELECT logical_rows,logical_reads FROM kaname._authority_resource_unregistration_prepare_v2($1::jsonb,$2,$3)`
		}
		if in.Action == kaname.ResourceDecisionRecordRefusal {
			trace.Stage = "private refusal prepare"
			prepareSQL = `SELECT logical_rows,logical_reads FROM kaname._authority_resource_refusal_prepare_v2($1::jsonb,$2,$3)`
		}
		if err = rc.QueryRow(ctx, prepareSQL, proposal.payload, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads); err != nil {
			return result, trace, err
		}
		if err = chargeNativePolicyBudget(budget, rows, reads); err != nil {
			return result, trace, err
		}
		proposal.prepared = writer
	}
	if withIssuer {
		trace.Stage = "held first registration issuer population"
		if err = chargeNativePolicyBudget(budget, 2, 1); err != nil {
			return result, trace, err
		}
		if err = rc.QueryRow(ctx, `SELECT registration_authority->'initial_issuer_population',
 EXISTS (SELECT 1 FROM kaname.authority_policy_epoch WHERE key='object:'||
  jsonb_build_array(registration_certificate->>'object_type',registration_certificate->>'object_id')::text)
 FROM pg_temp.kaname_authority_resource_manifest
 WHERE state='prepared' AND decision_at IS NULL AND mode='global'
 AND registration_authority#>>'{initial_issuer_population,nonce}'=nonce
 AND registration_authority#>>'{initial_issuer_population,backend}'=backend
 AND registration_authority#>>'{initial_issuer_population,transaction_id}'=transaction_id`).
			Scan(&trace.FirstRegistrationIssuerReceipt, &trace.FirstRegistrationIssuerNewEpoch); err != nil {
			return result, trace, err
		}
	}
	trace.Stage = "current source and catalog"
	if err = source.recheck(ctx, writer); err != nil {
		return result, trace, err
	}
	if err = proposal.recheckCatalogs(ctx, writer, parents); err != nil {
		return result, trace, err
	}
	if withCombinedHolds {
		trace.Stage = "held first registration source manifest"
		if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
			return result, trace, err
		}
		if err = rc.QueryRow(ctx, `SELECT registration_authority->'initial_label_hold',
 registration_authority ? 'initial_topology_hold',registration_authority->'initial_holder_generations',
 registration_authority->'initial_role_custody',registration_authority->'initial_relation_custody'
 FROM pg_temp.kaname_authority_resource_manifest WHERE state='prepared' AND decision_at IS NULL`).
			Scan(&trace.FirstRegistrationLabelReceipt, &trace.FirstRegistrationTopologyHeld, &trace.FirstRegistrationHolderReceipt,
				&trace.FirstRegistrationRoleCustody, &trace.FirstRegistrationRelationCustody); err != nil {
			return result, trace, err
		}
		var label struct {
			Census    initialRegistrationScopeReceipt `json:"census"`
			Authority struct {
				SourceCount *int `json:"source_count"`
			} `json:"authority"`
			Requirements []json.RawMessage `json:"requirements"`
		}
		if err = json.Unmarshal(trace.FirstRegistrationLabelReceipt, &label); err != nil {
			return result, trace, err
		}
		if !label.Census.matches(bindingCensus, true) || !trace.FirstRegistrationTopologyHeld {
			return result, trace, kaname.ErrSourceUnconfirmed
		}
		trace.FirstRegistrationAbsenceReads = label.Census.AbsenceReads
		trace.FirstRegistrationScopeCounts = bindingCensus.counts
		trace.FirstRegistrationScopeBindings = label.Census.ScopeBindings
		trace.FirstRegistrationNamedCount = label.Census.NamedCount
		trace.FirstRegistrationHeldDefinitions = len(label.Requirements)
		trace.FirstRegistrationApplySources = label.Authority.SourceCount
	} else if receipt != nil {
		trace.Stage = "held first registration absence and scope bindings"
		if scopeCheck == omitPrivateRegistrationProjectWitness {
			if len(bindingCensus.scopes) == 0 || len(bindingCensus.scopes[0].States) == 0 {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			bindingCensus.scopes[0].States = []string{}
		}
		withNamed := scopeCheck == confirmPrivateRegistrationNamed || scopeCheck == omitPrivateRegistrationNamedWitness ||
			withTopology
		if withNamed {
			trace.Stage = "held first registration named bindings"
		}
		if scopeCheck == omitPrivateRegistrationNamedWitness {
			bindingCensus.named = nil
		}
		// Protected preparation requires the already captured named census.
		// The project scope remains the only missing witness in this probe.
		protectedProjectCheck := scopeCheck == omitPrivateRegistrationProjectWitness && len(in.InitialAccessLabels) != 0
		proof, err := bindingCensus.recheck(ctx, proposal, writer, receipt, withNamed || protectedProjectCheck)
		if err != nil {
			return result, trace, err
		}
		trace.FirstRegistrationAbsenceReads = proof.AbsenceReads
		trace.FirstRegistrationScopeCounts = bindingCensus.counts
		trace.FirstRegistrationScopeBindings = proof.ScopeBindings
		trace.FirstRegistrationNamedCount = proof.NamedCount
		if proof.labelHold != nil {
			trace.FirstRegistrationHeldDefinitions = proof.labelHold.Definitions
			trace.FirstRegistrationApplySources = proof.labelHold.Sources
			if err := rc.QueryRow(ctx, `SELECT registration_authority->'initial_label_hold'
 FROM pg_temp.kaname_authority_resource_manifest`).Scan(&trace.FirstRegistrationLabelReceipt); err != nil {
				return result, trace, err
			}
		}
	}
	if withTopology && !withCombinedHolds {
		trace.Stage = "held first registration topology"
		switch scopeCheck {
		case omitPrivateRegistrationTopology:
			topology = topology[:len(topology)-1] // even the empty cluster frontier is required
		case stalePrivateRegistrationTopology:
			topology[2].States = []string{"[]"}
		}
		if err := bindingCensus.holdTopology(ctx, proposal, writer, topology); err != nil {
			return result, trace, err
		}
		trace.FirstRegistrationTopologyHeld = true
	}
	if withHolders && !withCombinedHolds {
		trace.Stage = "held first registration holder generations"
		switch scopeCheck {
		case omitPrivateRegistrationHolderAxis:
			holders = holders[:len(holders)-1]
		case stalePrivateRegistrationHolderGeneration:
			// Preserve the actual row and TID. An older xmin alone must fail.
			if len(holders[1].States) == 0 {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			_, suffix, ok := strings.Cut(holders[1].States[0], `", `)
			if !ok {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			holders[1].States[0] = `["0", ` + suffix
		}
		if err := bindingCensus.holdHolderGenerations(ctx, proposal, writer, holders); err != nil {
			return result, trace, err
		}
		if err := rc.QueryRow(ctx, `SELECT registration_authority->'initial_holder_generations'
 FROM pg_temp.kaname_authority_resource_manifest`).Scan(&trace.FirstRegistrationHolderReceipt); err != nil {
			return result, trace, err
		}
		if observeHolds != nil {
			observeHolds(trace.BackendPID)
		}
	}
	if initialGrantCapture != nil {
		trace.Stage = "first registration role projections"
		trace.FirstRegistrationRoleProjections, err = initialGrantCapture.observeRoleProjections(ctx, writer)
		if err != nil {
			return result, trace, err
		}
	}
	if withIssuer {
		trace.Stage = "held first registration issuer witnesses"
		switch scopeCheck {
		case stalePrivateRegistrationIssuerEpoch:
			var epochs map[string]json.RawMessage
			if err := json.Unmarshal(issuer.epochs, &epochs); err != nil {
				return result, trace, err
			}
			// Keep the real generation and change only the module epoch revision.
			key := subjectPolicyKey(issuer.request.actor)
			var pair []json.RawMessage
			if err := json.Unmarshal(epochs[key], &pair); err != nil || len(pair) != 2 {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			if string(pair[1]) == "0" {
				pair[1] = json.RawMessage("1")
			} else {
				pair[1] = json.RawMessage("0")
			}
			epochs[key], err = json.Marshal(pair)
			if err != nil {
				return result, trace, err
			}
			issuer.epochs, err = json.Marshal(epochs)
			if err != nil {
				return result, trace, err
			}
		case stalePrivateRegistrationProducerReceipt:
			if len(issuer.producers.receipts) == 0 {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			// Change only the captured heap generation, keeping its exact key and row.
			last := &issuer.producers.receipts[len(issuer.producers.receipts)-1]
			_, suffix, ok := strings.Cut(last.state, `", `)
			if !ok {
				return result, trace, kaname.ErrSourceUnconfirmed
			}
			last.state = `["0", ` + suffix
		}
		if err = issuer.recheck(ctx, proposal, writer); err != nil {
			return result, trace, err
		}
		trace.FirstRegistrationIssuerRechecked = true
	}
	trace.Stage = "actual finalize"
	if err = proposal.finalize(ctx, writer, lifetime, budget); err != nil {
		return result, trace, registration.finalAuthorityError(err)
	}
	trace.Finalized = true
	trace.Stage = "actual final authority"
	if registration != nil {
		if err = registration.authorize(ctx, gate, writer); err != nil {
			return result, trace, err
		}
		trace.Authorized = true
	}
	trace.Stage = "actual Register body"
	decision := &resourceDecisionTx{Tx: rc, lifetime: lifetime, owner: writer}
	if in.Action == kaname.ResourceDecisionRecordRefusal {
		trace.Stage = "actual refusal audit body"
		result, err = refusal.apply(ctx, decision)
	} else if in.Action == kaname.ResourceDecisionUnregister {
		trace.Stage = "actual Unregister body"
		if registration.unregistration == nil {
			return result, trace, kaname.ErrSourceUnconfirmed
		}
		result, err = registration.unregistration.apply(ctx, decision)
	} else {
		result, err = registration.registration.applyRegister(ctx, decision)
	}
	if err != nil {
		return result, trace, err
	}
	trace.BodyExecuted = true
	if err = ctx.Err(); err != nil {
		return result, trace, err
	}
	trace.Stage = "actual Commit"
	commitStarted = true
	if err = decision.Commit(ctx); err != nil {
		return result, trace, err
	}
	active = nil
	trace.Committed = true
	trace.Stage = "committed"
	return result, trace, nil
}
