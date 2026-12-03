// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

type resourcePublicationExecutor struct {
	repo        *Repository
	runtimeOID  uint32
	runtimeName string
}

// WithGen1PublicationExecutor reuses the configured role writer LOGIN. The
// owner facade verifies its exact pairing with the ordinary runtime.
func (r *ResourceDecisionRunner) WithGen1PublicationExecutor(ctx context.Context, seat *Repository) (*ResourceDecisionRunner, error) {
	if seat == nil {
		return r, nil
	}
	if r == nil || r.repo == nil || r.repo.fullContract != nil || seat.fullContract != nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	var oid uint32
	var name string
	if err := r.repo.master.QueryRow(ctx, `SELECT oid,rolname::text
 FROM pg_catalog.pg_roles WHERE rolname=session_user AND current_user=session_user`).Scan(&oid, &name); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return r.withPublicationExecutor(ctx, seat, oid, name)
}

// WithFullPublicationExecutor is independent of the first-registration
// enrollment. Static and published FULL use their exact pinned repository.
func (r *ResourceDecisionRunner) WithFullPublicationExecutor(ctx context.Context, role *RolePolicyWriters) (*ResourceDecisionRunner, error) {
	if role == nil {
		return r, nil
	}
	if r == nil || role.ValidateFor(r.repo, r.bundle) != nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	return r.withPublicationExecutor(ctx, role.policy.repo, role.runtimeOID, role.runtimeName)
}

func (r *ResourceDecisionRunner) withPublicationExecutor(ctx context.Context, seat *Repository, oid uint32, runtime string) (*ResourceDecisionRunner, error) {
	if r.publicationExecutor != nil || seat == nil || seat.master == nil || r.repo.master == seat.master ||
		oid == 0 || runtime != r.repo.master.Config().ConnConfig.User || !sameAuthorityEndpoint(r.repo, seat) {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	var ready bool
	const query = `SELECT current_user=session_user AND kaname.authority_resource_publication_ready_v1($1::oid,$2)
 AND kaname.authority_resource_ordinary_registration_ready_v1($1::oid,$2)`
	if err := seat.master.QueryRow(ctx, query, oid, runtime).Scan(&ready); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	out := *r
	out.publicationExecutor = &resourcePublicationExecutor{repo: seat, runtimeOID: oid, runtimeName: runtime}
	return &out, nil
}

type publicationExecutorClock struct {
	At    time.Time `json:"at"`
	Rows  int       `json:"rows"`
	Reads int       `json:"reads"`
}

func (e *resourcePublicationExecutor) prepare(ctx context.Context, tx pgx.Tx, g *resourcePublicationGrant, p *resourceDecisionProposal, footprint resourceFenceFootprint) (*authorityWriteTx, error) {
	src := g.stage.source
	life, budget := src.lifetime, src.budget
	if e == nil || tx.Conn() != life.conn || p.lifetime != life || p.prepared != nil || !src.sealed ||
		!g.plan.global || g.plan.nativeBudget != budget || footprint.sourceWrite || footprint.plan.Mode != kaname.AuthorityFenceGlobal {
		return nil, kaname.ErrSourceUnconfirmed
	}
	owners, err := json.Marshal(footprint.owners)
	if err != nil {
		return nil, err
	}
	population, err := g.plan.population.json()
	if err != nil {
		return nil, err
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	id := life.bundle.Identity()
	const query = `SELECT kaname.authority_resource_publication_prepare_v1(
 $1::jsonb,$2::jsonb,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9,$10::oid,$11)`
	var held publicationExecutorClock
	if err := tx.QueryRow(ctx, query, p.payload, owners, id.ModelID, id.CatalogID, id.ProjectorVersion,
		population, g.plan.epochs, budget.RemainingRows(), budget.RemainingReads(), e.runtimeOID, e.runtimeName).Scan(&held); err != nil {
		return nil, err
	}
	if held.At.IsZero() || held.Rows < 1 || held.Reads < 1 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, held.Rows, held.Reads); err != nil {
		return nil, err
	}
	if e.repo.fullContract != nil {
		if err := e.repo.fullContract.profile.ConfirmPublication(ctx, tx); err != nil {
			return nil, err
		}
	}
	writer := &authorityWriteTx{writeTx: &writeTx{readTx: readTx{tx: tx}}, fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: held.At.UTC()}}
	if err := life.prepare(writer); err != nil {
		return nil, err
	}
	p.prepared = writer
	return writer, nil
}

func (g *resourcePublicationGrant) finalize(ctx context.Context, w *authorityWriteTx, p *resourceDecisionProposal) error {
	src := g.stage.source
	life, budget := src.lifetime, src.budget
	if g.writer != w || p.lifetime != life || p.prepared != w || !life.beforeDecision(w) || !src.sealed {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return err
	}
	var held publicationExecutorClock
	const query = `SELECT kaname.authority_resource_publication_clock_v1($1::jsonb,$2,$3)`
	if err := w.tx.QueryRow(ctx, query, p.intent, budget.RemainingRows(), budget.RemainingReads()).Scan(&held); err != nil {
		return err
	}
	if held.At.IsZero() || held.Rows < 1 || held.Reads < 1 {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, held.Rows, held.Reads); err != nil {
		return err
	}
	w.fence.decisionAt = held.At.UTC()
	return life.bind(w)
}

func (g *resourcePublicationGrant) apply(ctx context.Context, w *authorityWriteTx, p *resourceDecisionProposal) (kaname.ResourceDecisionResult, error) {
	var empty kaname.ResourceDecisionResult
	src := g.stage.source
	if g.writer != w || p.prepared != w || !p.lifetime.valid(w, src.lifetime.bundle) ||
		g.plan.producers.owner != w || w.producerBudget != src.budget {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(src.budget, 0, 1); err != nil {
		return empty, err
	}
	pending := struct {
		publicationExecutorClock
		Result kaname.ResourceDecisionResult `json:"result"`
	}{}
	const query = `SELECT kaname.authority_resource_publication_apply_v1($1::jsonb,$2,$3,$4,$5)`
	if err := w.tx.QueryRow(ctx, query, p.intent, src.lifetime.at, g.plan.request.actor.ID,
		src.budget.RemainingRows(), src.budget.RemainingReads()).Scan(&pending); err != nil {
		return empty, err
	}
	if !pending.At.Equal(src.lifetime.at) || pending.Result.CatalogType != g.stage.registration.row.ObjectType ||
		!pending.Result.Changed || pending.Rows < 1 || pending.Reads < 1 {
		return empty, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(src.budget, pending.Rows, pending.Reads); err != nil {
		return empty, err
	}
	return pending.Result, ctx.Err()
}
