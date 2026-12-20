// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type initialRegistrationSourceHolds struct {
	Absence   resourceProposalSource                 `json:"absence"`
	Scopes    []resourceProposalSource               `json:"scopes"`
	Named     *resourceProposalSource                `json:"named"`
	Topology  []resourceProposalSource               `json:"topology"`
	Holders   []resourceProposalSource               `json:"holders"`
	Roles     initialRegistrationRoleHoldSources     `json:"roles"`
	Relations initialRegistrationRelationHoldSources `json:"relations"`
}

// The proposal and candidate effects are derived from the same RR capture.
// Neither can authorize a write without the held-source checks in RC.
type initialRegistrationDecision struct {
	capture          *initialRegistrationCapture
	issuer           *initialRegistrationIssuerCapture
	effects          initialRegistrationGrantEffects
	work             *granteffect.ProofBudget
	projections      map[domain.RoleID]bool
	projectionWriter *authorityWriteTx
	noIncomingEdges  bool
	installation     *resourceInstallationCapture
}

func (s *resourceRegistrationStage) prepareInitialRegistrationDecision(ctx context.Context, repo *Repository) (*resourceDecisionProposal, *initialRegistrationDecision, error) {
	if s == nil || s.registration == nil || s.source == nil || s.registration.parents == nil ||
		s.registration.footprint == nil || s.source != s.registration.parents.source || repo == nil {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	preparation := s.registration
	s.registration.footprint.global = true
	var err error
	s.footprint, err = preparation.footprint.classified()
	if err != nil {
		return nil, nil, err
	}
	if s.footprint.plan.Mode != kaname.AuthorityFenceGlobal {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}

	if err := preparation.captureAbsentInitialRegistration(ctx); err != nil {
		return nil, nil, err
	}
	absenceKey := resourceSourceKey{kind: resourceSourceMetadataPolicyReceipt,
		typ: preparation.catalog.identity.Dotted, id: preparation.row.ObjectID}
	absence, ok := s.source.entries[absenceKey]
	if !ok {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	// The ordinary envelope includes the root witnesses except for the
	// dedicated metadata-policy absence predicate. Keep it for the shared RC recheck.
	delete(s.source.entries, absenceKey)
	envelope, catalogs, err := makeResourceRegistrationEnvelope(preparation.input, preparation.parents, s.footprint, s)
	s.source.entries[absenceKey] = absence
	if err != nil {
		return nil, nil, err
	}
	if len(preparation.input.InitialAccessLabels) == 0 {
		// The private first-registration certificate uses a present object to
		// distinguish the held program from the normal registration program.
		// Retain the ordinary public intent encoding everywhere else.
		envelope.Intent, err = json.Marshal(struct {
			kaname.ResourceDecisionIntent
			InitialAccessLabels domain.Labels
		}{ResourceDecisionIntent: preparation.input, InitialAccessLabels: domain.Labels{}})
		if err != nil {
			return nil, nil, err
		}
	}
	captured, err := preparation.captureInitialRegistrationLabels(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !captured.hasNamedWitness() {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	topology, err := captured.topologySources()
	if err != nil {
		return nil, nil, err
	}
	holders, err := captured.holderSources()
	if err != nil {
		return nil, nil, err
	}
	work := granteffect.NewProofBudget()
	effects, err := captured.compileGrantEffects(ctx, work)
	if err != nil {
		return nil, nil, err
	}
	roles, err := captured.roleHoldSources(ctx)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := captured.captureIssuerPolicy(ctx, repo)
	if err != nil {
		return nil, nil, err
	}
	envelope.InitialIssuer, err = issuer.population.json()
	if err != nil {
		return nil, nil, err
	}
	envelope.InitialSourceHolds = &initialRegistrationSourceHolds{
		Absence: resourceSourceProposal(absenceKey, absence), Scopes: captured.scopes, Named: captured.named,
		Topology: topology, Holders: holders, Roles: roles, Relations: captured.relationHolds,
	}
	proposal, err := finishResourceDecisionProposal(envelope, s.source.lifetime, catalogs)
	if err != nil {
		return nil, nil, err
	}
	return proposal, &initialRegistrationDecision{
		capture: captured, issuer: issuer, effects: effects, work: work, installation: s.installation,
	}, nil
}
