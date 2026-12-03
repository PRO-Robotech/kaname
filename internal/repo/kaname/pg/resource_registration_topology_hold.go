// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

// Keep these eleven RR predicates outside the general resource proposal. Their
// coordinates and completeness are checked independently by the signed writer.
func (c *initialRegistrationBindingCensus) topologySources() ([]resourceProposalSource, error) {
	if c == nil || c.registration == nil || c.registration.parents == nil || c.source == nil ||
		c.registration.parents.source != c.source {
		return nil, kaname.ErrSourceUnconfirmed
	}
	project, account := c.registration.row.ParentProjectID, c.registration.row.ParentAccountID
	const cluster = domain.ClusterSingletonID
	keys := []resourceSourceKey{
		{kind: resourceSourceProject, typ: "project", id: project},
		{kind: resourceSourceIAMObject, typ: domain.ScopeTypeAccountDotted, id: account},
		{kind: resourceSourceRegistrationCluster, typ: "cluster", id: cluster},
		{kind: resourceSourcePointerFacts, typ: "project", id: project},
		{kind: resourceSourcePointerFacts, typ: "account", id: account},
	}
	for _, kind := range []resourceSourceKind{resourceSourceParentEdges, resourceSourceRegistrationParents} {
		for _, scope := range initialRegistrationBindingScopes(project, account) {
			keys = append(keys, resourceSourceKey{kind: kind, typ: scope.Type, id: scope.ID})
		}
	}
	return c.capturedHoldSources(keys)
}

// The ledger predicate is keyed by the emitted object, regardless of its
// producer. Canonical cluster grants and all folded facts are separate axes.
func (c *initialRegistrationBindingCensus) holderSources() ([]resourceProposalSource, error) {
	if c == nil || c.registration == nil || c.registration.parents == nil || c.source == nil ||
		c.registration.parents.source != c.source {
		return nil, kaname.ErrSourceUnconfirmed
	}
	row := c.registration.row
	keys := make([]resourceSourceKey, 0, 5)
	for _, scope := range initialRegistrationBindingScopes(row.ParentProjectID, row.ParentAccountID) {
		keys = append(keys, resourceSourceKey{kind: resourceSourceFactLedgerHolders, typ: scope.Type, id: scope.ID})
	}
	for _, kind := range []resourceSourceKind{resourceSourcePointerFacts, resourceSourceClusterFactHolders} {
		keys = append(keys, resourceSourceKey{kind: kind, typ: "cluster", id: domain.ClusterSingletonID})
	}
	return c.capturedHoldSources(keys)
}

func (c *initialRegistrationBindingCensus) capturedHoldSources(keys []resourceSourceKey) ([]resourceProposalSource, error) {
	sources := make([]resourceProposalSource, 0, len(keys))
	for _, key := range keys {
		rows, captured := c.source.entries[key]
		if !captured {
			return nil, kaname.ErrSourceUnconfirmed
		}
		sources = append(sources, resourceSourceProposal(key, rows))
	}
	return sources, nil
}

func (c *initialRegistrationBindingCensus) holdBudget(proposal *resourceDecisionProposal, writer *authorityWriteTx) (*relverdict.AdministrativeReadBudget, error) {
	if c == nil || c.source == nil || !c.source.sealed || proposal == nil || proposal.lifetime != c.source.lifetime ||
		proposal.prepared != writer || !proposal.lifetime.beforeDecision(writer) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	budget := c.source.budget
	return budget, chargeNativePolicyBudget(budget, 0, 1)
}

func (c *initialRegistrationBindingCensus) holdTopology(ctx context.Context, proposal *resourceDecisionProposal, writer *authorityWriteTx, sources []resourceProposalSource) error {
	budget, err := c.holdBudget(proposal, writer)
	if err != nil {
		return err
	}
	var rows, reads int
	err = writer.tx.QueryRow(ctx, `SELECT logical_rows,logical_reads
 FROM kaname._authority_resource_first_registration_topology_hold_v1($1::jsonb,$2,$3)`,
		sources, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	if err != nil {
		return err
	}
	return chargeRegistrationHold(budget, sources, rows, reads, 64, 32)
}

func (c *initialRegistrationBindingCensus) holdHolderGenerations(ctx context.Context, proposal *resourceDecisionProposal, writer *authorityWriteTx, sources []resourceProposalSource) error {
	budget, err := c.holdBudget(proposal, writer)
	if err != nil {
		return err
	}
	var rows, reads int
	err = writer.tx.QueryRow(ctx, `SELECT logical_rows,logical_reads
 FROM kaname._authority_resource_first_registration_holder_generations_v1($1::jsonb,$2,$3)`,
		sources, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	if err != nil {
		return err
	}
	return chargeRegistrationHold(budget, sources, rows, reads, 32, 16)
}

func chargeRegistrationHold(budget *relverdict.AdministrativeReadBudget, sources []resourceProposalSource, rows, reads, fixedRows, fixedReads int) error {
	expectedRows := fixedRows
	for _, item := range sources {
		expectedRows += len(item.States)
	}
	if rows != expectedRows || reads != fixedReads+len(sources) {
		return kaname.ErrSourceUnconfirmed
	}
	return chargeNativePolicyBudget(budget, rows, reads)
}
