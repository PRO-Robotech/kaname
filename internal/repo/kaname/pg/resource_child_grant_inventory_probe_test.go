// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type UserChildGrantInventoryProbe struct {
	Flat                    []domain.ResourceRef
	Stored                  []domain.ResourceRef
	CurrentRoleHolder       bool
	EmptyChildFactPredicate bool
	Rechecked               bool
	SelectedOutcome         string
	SelectedVersion         time.Time
	DecisionAt              time.Time
	BranchCount             int
}

func ProbeUserChildGrantInventory(ctx context.Context, conn *pgx.Conn, bundle *granteffect.Bundle,
	in kaname.UserChildRegistrationInput, principal operations.Principal,
) (UserChildGrantInventoryProbe, error) {
	return probeUserChildGrantInventory(ctx, conn, bundle, in, principal, false)
}

func ProbeUserChildHeldGrantProjection(ctx context.Context, conn *pgx.Conn, bundle *granteffect.Bundle,
	in kaname.UserChildRegistrationInput, principal operations.Principal,
) (UserChildGrantInventoryProbe, error) {
	return probeUserChildGrantInventory(ctx, conn, bundle, in, principal, true)
}

func probeUserChildGrantInventory(ctx context.Context, conn *pgx.Conn, bundle *granteffect.Bundle,
	in kaname.UserChildRegistrationInput, principal operations.Principal, selectProjection bool,
) (UserChildGrantInventoryProbe, error) {
	var out UserChildGrantInventoryProbe
	ctx = operations.WithPrincipal(ctx, principal)
	lifetime, err := newResourceAttemptLifetime(conn, bundle)
	if err != nil {
		return out, err
	}
	defer lifetime.close()
	rr, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, err
	}
	defer func() { _ = rr.Rollback(context.WithoutCancel(ctx)) }()
	budget := &relverdict.AdministrativeReadBudget{}
	r := &ResourceDecisionRunner{bundle: bundle}
	stage, err := r.stageUserChildRegistration(ctx, rr, lifetime, in, principal, budget)
	if err != nil {
		return out, err
	}
	inventory, err := stage.captureGrantInventory(ctx)
	if err != nil {
		return out, err
	}
	root := inventory.topology.root
	facts, captured := inventory.parents.source.entries[resourceSourceKey{kind: resourceSourcePointerFacts, typ: root.Type, id: root.ID}]
	out = UserChildGrantInventoryProbe{Flat: slices.Clone(inventory.topology.flat), Stored: slices.Clone(inventory.topology.stored),
		EmptyChildFactPredicate: captured && len(facts) == 0 && inventory.parents.source.sealed}
	for _, holder := range inventory.holders {
		if !holder.roleless && holder.folded && holder.subjectPresent && holder.row.tuple.Relation == stage.authorization.target.ParentAction {
			out.CurrentRoleHolder = true
		}
	}
	proposal, err := stage.proposal()
	if err != nil {
		return out, err
	}
	if err = stage.source.seal(); err != nil {
		return out, err
	}
	if err = rr.Rollback(context.WithoutCancel(ctx)); err != nil {
		return out, err
	}
	if stage.footprint.plan.Mode != kaname.AuthorityFenceGlobal {
		return out, kaname.ErrSourceUnconfirmed
	}
	rc, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return out, err
	}
	defer func() { _ = rc.Rollback(context.WithoutCancel(ctx)) }()
	owners, err := json.Marshal(append([]kaname.AuthorityOwnerRef{}, stage.footprint.owners...))
	if err != nil {
		return out, err
	}
	identity := bundle.Identity()
	var entryAt time.Time
	if err = rc.QueryRow(ctx, `SELECT kaname.authority_resource_source_enter_v3(
 'global',ARRAY[]::text[],$1::jsonb,$2,$3,$4)`, owners, identity.ModelID, identity.CatalogID, identity.ProjectorVersion).Scan(&entryAt); err != nil {
		return out, err
	}
	w := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: rc}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: entryAt}}
	if err = lifetime.prepare(w); err != nil {
		return out, err
	}
	if err = proposal.prewait(ctx, w, budget); err != nil {
		return out, err
	}
	if err = inventory.recheck(ctx, proposal, w); err != nil {
		return out, err
	}
	out.Rechecked = inventory.rechecked == proposal
	if selectProjection {
		if err = proposal.finalize(ctx, w, lifetime, budget); err != nil {
			return out, err
		}
		selected, err := inventory.selectedGrantProjection(ctx, proposal, w)
		if err != nil {
			return out, err
		}
		out.SelectedOutcome, out.SelectedVersion, out.DecisionAt = selected.Outcome, selected.SourceVersion, selected.DecisionAt
		if selected.Certificate != nil {
			out.BranchCount = len(selected.Certificate.Hierarchies)
		}
	}
	return out, nil
}
