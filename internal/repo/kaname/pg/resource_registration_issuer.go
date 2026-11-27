// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
)

// Keep the completed RR plan attached to the exact registration attempt.
type initialRegistrationIssuerCapture struct {
	*policyPlan
	registration *initialRegistrationCapture
	receiptCount int
	checked      *resourceDecisionProposal
}

const registrationIssuerQuery = `SELECT kaname.authority_resource_first_registration_issuer_v1(
 $1::jsonb,$2::jsonb,$3::text[],$4::jsonb,$5,$6)`

type initialRegistrationIssuerCost struct {
	Relations int   `json:"relations"`
	Advisory  int   `json:"advisory"`
	Rows      int   `json:"rows"`
	Reads     int   `json:"reads"`
	Equal     *bool `json:"equal"`
}

const registrationIssuerHeaderRows, registrationIssuerHeaderReads = 16, 12

type initialRegistrationIssuerExpected struct {
	Population json.RawMessage `json:"population"`
	Actor      string          `json:"actor"`
	Service    string          `json:"service"`
	ObjectType string          `json:"object_type"`
	ObjectID   string          `json:"object_id"`
}

// Capture the issuer's read plan on the same RR snapshot as the NEW image.
// Its guards, questions and positive receipts still need owner-side protection
// and comparison before they can participate in a decision.
func (c *initialRegistrationCapture) captureIssuerPolicy(ctx context.Context, repo *Repository) (*initialRegistrationIssuerCapture, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.initialRegistrationBindingCensus == nil || c.registration == nil || c.registration.parents == nil ||
		c.source == nil || c.source != c.registration.parents.source || c.source.sealed || c.source.budget == nil ||
		c.source.stageTX == nil || c.source.stageTX != c.registration.parents.tx || c.source.conn == nil ||
		c.source.stageTX.Conn() != c.source.conn || c.source.lifetime == nil || c.source.lifetime.conn != c.source.conn ||
		c.source.lifetime.ended || c.source.lifetime.prepared != nil || c.source.lifetime.writer != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	module := c.registration.module
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(module.actor)}
	if !module.valid() || actor != c.actor {
		return nil, kaname.ErrSourceUnconfirmed
	}
	scopes := initialRegistrationBindingScopes(c.registration.row.ParentProjectID, c.registration.row.ParentAccountID)
	plan, err := c.captureInitialObjectIssuer(ctx, repo, scopes, scopes[0], policyWriteRequest{kind: kaname.AuthorityResource, actor: actor, global: true})
	if err != nil {
		return nil, err
	}
	return &initialRegistrationIssuerCapture{policyPlan: plan, registration: c, receiptCount: len(plan.producers.receipts)}, nil
}

func (c *initialRegistrationCapture) captureInitialObjectIssuer(ctx context.Context, repo *Repository, scopes []domain.ScopeAnchor, ownerScope domain.ScopeAnchor, request policyWriteRequest) (*policyPlan, error) {
	if request.nativeQuestions == nil {
		request.nativeQuestions = newNativePolicyQuestions()
	}
	if err := c.declareInitialObjectIssuer(ctx, request.actor, scopes, ownerScope, request.nativeQuestions); err != nil {
		return nil, err
	}
	request.readRoles = append(slices.Clone(request.readRoles), c.projectionRoleIDs()...)
	slices.Sort(request.readRoles)
	request.readRoles = slices.Compact(request.readRoles)
	// NEW object write epochs belong to the registration plan. This read
	// plan names existing issuer, role and scope epochs only.
	policy := &GrantPolicyWriters{repo: repo, bundle: c.source.lifetime.bundle}
	policy, err := policy.WithCapturedProducerSources()
	if err != nil {
		return nil, err
	}
	plan, err := policy.discoverPolicyPlanWithRows(ctx, c.source.stageTX, request, 0, c.source.budget)
	if err != nil {
		return nil, err
	}
	if plan == nil || plan.producers == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return plan, nil
}

// declareInitialObjectIssuer adds all standing and content questions to the
// writer's own policy plan, including roles whose sources exist only in the ledger.
func (c *initialRegistrationCapture) declareInitialObjectIssuer(ctx context.Context, actor domain.Subject, scopes []domain.ScopeAnchor, ownerScope domain.ScopeAnchor, questions *nativePolicyQuestions) error {
	if err := chargeNativePolicyBudget(c.source.budget, len(c.bindings)+len(c.ledgerHolders), 0); err != nil {
		return err
	}
	for _, scope := range scopes {
		if err := questions.scopeAdmin(actor, scope); err != nil {
			return err
		}
	}
	if err := questions.createBinding(actor, ownerScope); err != nil {
		return err
	}
	type coordinate struct {
		role  domain.RoleID
		scope domain.ScopeAnchor
	}
	seen := make(map[coordinate]bool)
	roles := make(map[domain.RoleID]domain.Role)
	addRole := func(id domain.RoleID, scope domain.ScopeAnchor) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := coordinate{role: id, scope: scope}
		if seen[key] {
			return nil
		}
		role, known := roles[id]
		if len(seen) >= nativeQuestionLimit || (!known && len(roles) >= kaname.MaxAuthorityOwnershipRefs) {
			return kaname.ErrSourceReadLimit
		}
		if !known {
			var err error
			role, err = selectorMoveGrantRole(c.source, id)
			if err != nil {
				return err
			}
			roles[id] = role
		}
		// Keep the guard for a withdrawn role. Its source cannot issue a new
		// binding capability and the current role may change before RC entry.
		seen[key] = true
		if role.Lifecycle.State == domain.RoleLifecycleWithdrawn {
			return nil
		}
		if err := chargeNativePolicyBudget(c.source.budget, len(role.Rules), 0); err != nil {
			return err
		}
		return questions.bindingRole(actor, scope, role)
	}
	for _, carrier := range c.bindings {
		if err := addRole(carrier.binding.Role.ID, carrier.binding.Scope); err != nil {
			return err
		}
		if err := chargeNativePolicyBudget(c.source.budget, len(carrier.binding.Role.Rules), 0); err != nil {
			return err
		}
		_, caps, err := domain.SplitGrantCapabilityRules(carrier.binding.Role.Rules)
		if err != nil {
			return err
		}
		if err := questions.accessLabelCapabilities(actor, carrier.binding.Scope, caps); err != nil {
			return err
		}
	}
	for _, holder := range c.ledgerHolders {
		if holder.binding.RoleID != "" {
			if err := addRole(holder.binding.RoleID, scopeAnchorFor(holder.binding)); err != nil {
				return err
			}
		}
	}

	return nil
}

// Compare RR evidence after all resource waits and before the final clock.
// This does not bind a semantic writer or establish producer eligibility.
func (i *initialRegistrationIssuerCapture) recheck(ctx context.Context, proposal *resourceDecisionProposal, writer *authorityWriteTx) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if i == nil || i.checked != nil || i.policyPlan == nil || i.registration == nil || i.registration.initialRegistrationBindingCensus == nil {
		return kaname.ErrSourceUnconfirmed
	}
	c := i.registration
	if c.registration == nil || c.registration.parents == nil || c.source == nil || c.registration.parents.source != c.source ||
		!c.source.sealed || c.source.budget == nil || proposal == nil || proposal.lifetime != c.source.lifetime ||
		proposal.prepared != writer || !proposal.lifetime.beforeDecision(writer) || writer.fence.mode != kaname.AuthorityFenceGlobal ||
		!i.global || i.request.kind != kaname.AuthorityResource || i.request.actor != c.actor ||
		!c.registration.module.valid() || c.actor != (domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(c.registration.module.actor)}) ||
		i.native == nil || i.native.bundle != proposal.lifetime.bundle || i.nativeBudget != c.source.budget ||
		i.population == nil || i.producers == nil || i.producers.owner != nil || i.producers.actor != c.actor ||
		i.producers.conn != writer.tx.Conn() || i.producers.bundle != i.native.bundle || i.producers.budget != i.nativeBudget ||
		i.receiptCount != len(i.producers.receipts) || !i.guards["*"] || !i.guards[subjectPolicyKey(c.actor)] || len(i.epochs) == 0 {
		return kaname.ErrSourceUnconfirmed
	}
	if len(i.guards) > policyDiscoveryGuards {
		return kaname.ErrSourceReadLimit
	}
	population, err := i.population.json()
	if err != nil {
		return err
	}

	keys := slices.Sorted(maps.Keys(i.guards))
	var epochs map[string]json.RawMessage
	if json.Unmarshal(i.epochs, &epochs) != nil || len(epochs) != len(keys) {
		return kaname.ErrSourceUnconfirmed
	}
	for _, key := range keys {
		if _, present := epochs[key]; !present || !i.guards[key] {
			return kaname.ErrSourceUnconfirmed
		}
	}
	expected := initialRegistrationIssuerExpected{
		Population: population, Actor: string(c.actor.ID), Service: c.registration.module.serviceName,
		ObjectType: c.registration.row.ObjectType, ObjectID: c.registration.row.ObjectID,
	}

	// Reserve before either call so classification retry cannot reset the
	// work charged for the header or traversal of the held locks.
	if err := chargeNativePolicyBudget(i.nativeBudget, registrationIssuerHeaderRows, registrationIssuerHeaderReads); err != nil {
		return err
	}
	var header initialRegistrationIssuerCost
	if err := writer.tx.QueryRow(ctx, registrationIssuerQuery, proposal.intent, nil, nil, nil,
		registrationIssuerHeaderRows, registrationIssuerHeaderReads).Scan(&header); err != nil {
		return registrationIssuerSQLFailure(err)
	}
	if header.Relations < 1 || header.Relations > 256 || header.Advisory < 0 || header.Advisory > 4096 ||
		header.Rows != registrationIssuerHeaderRows || header.Reads != registrationIssuerHeaderReads || header.Equal != nil {
		return kaname.ErrSourceUnconfirmed
	}
	if !proposal.enrolled {
		return i.recheckIssuerEpochsAndReceipts(ctx, proposal, writer, header, expected, keys)
	}
	if err := i.recheckProducerCohort(ctx, proposal, writer, header, expected, keys); err != nil {
		return err
	}
	i.checked = proposal
	return nil
}

func (i *initialRegistrationIssuerCapture) recheckIssuerEpochsAndReceipts(ctx context.Context, proposal *resourceDecisionProposal, writer *authorityWriteTx, header initialRegistrationIssuerCost, expected initialRegistrationIssuerExpected, keys []string) error {
	encoded, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	locks := header.Relations + header.Advisory
	rows, reads := registrationIssuerHeaderRows+locks+6*len(keys)+2, registrationIssuerHeaderReads+locks+2
	if err := chargeNativePolicyBudget(i.nativeBudget, rows, reads); err != nil {
		return err
	}
	// Re-enumerating the population here would include the new epoch created
	// in prewait. Compare with its original signed receipt and exact RR keys.
	var witness initialRegistrationIssuerCost
	if err := writer.tx.QueryRow(ctx, registrationIssuerQuery, proposal.intent, encoded, keys, i.epochs,
		rows, reads).Scan(&witness); err != nil {
		return registrationIssuerSQLFailure(err)
	}
	if witness.Relations != header.Relations || witness.Advisory != header.Advisory ||
		witness.Rows != rows || witness.Reads != reads || witness.Equal == nil {
		return kaname.ErrSourceUnconfirmed
	}
	if !*witness.Equal {
		return kaname.ErrAuthorityClassificationChanged
	}
	return i.producers.recheckReceiptPages(ctx, writer)
}

// Подключает штатные источники Grant к удерживаемой попытке после выбора
// окончательного времени. План разрешает чтение только для того же issuer.
func (i *initialRegistrationIssuerCapture) bindForGrant(ctx context.Context, proposal *resourceDecisionProposal, w *authorityWriteTx) (*plannedSemanticWriteTx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if i == nil || i.policyPlan == nil || i.native == nil || proposal == nil ||
		i.checked != proposal || !proposal.enrolled || proposal.prepared != w ||
		!proposal.lifetime.valid(w, i.native.bundle) || w.fence.mode != kaname.AuthorityFenceGlobal ||
		w.nativeRead != nil || w.producerCaptures != nil || w.producerBudget != nil || w.policyGuards != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := i.producers.bind(w, i.native.bundle, i.nativeBudget); err != nil {
		return nil, err
	}
	w.policyGuards = maps.Clone(i.guards)
	w.nativeRead = &protectedNativeRead{boundary: i.native, global: true, budget: i.nativeBudget}
	return &plannedSemanticWriteTx{
		semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, i.native.bundle),
		actor:                    i.request.actor, nativeDeclared: len(i.native.questions) != 0,
	}, nil
}

func registrationIssuerSQLFailure(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "P1034":
			return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
		case pg.Code == "42501" && pg.ConstraintName == "resource_registration_issuer_unconfirmed":
			return errors.Join(kaname.ErrSourceUnconfirmed, err)
		case pg.Code == "54000":
			return errors.Join(kaname.ErrSourceReadLimit, err)
		}
	}
	return err
}
