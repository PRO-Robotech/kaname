// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type groupCreationCommand struct {
	enrollment *RolePolicyWriters
	census     *groupCreationCensus
	created    domain.Group
}

// Both enrolled statements start with SELECT followed immediately by their
// qualified function. A missing function in the body has a different context.
func (cmd *groupCreationCommand) entryError(err error) error {
	var pgErr *pgconn.PgError
	if cmd.enrollment != nil && errors.As(err, &pgErr) && pgErr.Code == "42883" &&
		pgErr.Position == int32(len("SELECT ")+1) && pgErr.InternalPosition == 0 && pgErr.Where == "" {
		return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return err
}

func (cmd *groupCreationCommand) enterGen1(ctx context.Context, tx pgx.Tx, plan *policyPlan) (*authorityWriteTx, error) {
	if plan.population == nil || !plan.population.valid() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	population := *plan.population
	encoded, err := population.json()
	if err != nil {
		return nil, err
	}
	c := cmd.census
	id := cmd.enrollment.policy.bundle.Identity()
	var at time.Time
	const entry = `SELECT kaname.authority_group_create_gen1_enter_v1($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::oid,$10)`
	err = tx.QueryRow(ctx, entry, c.group.AccountID, c.group.ID, c.actor.Type, c.actor.ID,
		id.ModelID, id.CatalogID, id.ProjectorVersion, encoded, cmd.enrollment.runtimeOID, cmd.enrollment.runtimeName).Scan(&at)
	if err != nil {
		return nil, cmd.entryError(err)
	}
	return &authorityWriteTx{population: &population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}, nil
}

func (cmd *groupCreationCommand) prewait(ctx context.Context, w *authorityWriteTx) error {
	c := cmd.census
	labels, err := marshalLabels(c.group.Labels)
	if err != nil {
		return err
	}
	var accessLabels json.RawMessage
	if len(c.group.AccessLabels) != 0 {
		accessLabels, err = marshalLabels(c.group.AccessLabels)
		if err != nil {
			return err
		}
	}
	input, err := json.Marshal(struct {
		ID           domain.GroupID     `json:"id"`
		AccountID    domain.AccountID   `json:"account_id"`
		Name         domain.GroupName   `json:"name"`
		Description  domain.Description `json:"description"`
		Labels       json.RawMessage    `json:"labels"`
		AccessLabels json.RawMessage    `json:"access_labels,omitempty"`
	}{c.group.ID, c.group.AccountID, c.group.Name, c.group.Description, labels, accessLabels})
	if err != nil {
		return err
	}
	b := c.held.source.budget
	var cost struct{ Rows, Reads int }
	if err = chargeNativePolicyBudget(b, 0, 1); err != nil {
		return err
	}
	query := `SELECT kaname._authority_group_create_prewait_v1($1::jsonb,$2,$3,$4,$5,$6)`
	args := []any{input, c.actor.Type, c.actor.ID, newAuditEventID(), b.RemainingRows(), b.RemainingReads()}
	if cmd.enrollment != nil {
		query = `SELECT kaname.authority_group_create_prewait_v1($1::jsonb,$2,$3,$4,$5,$6,$7::oid,$8)`
		args = append(args, cmd.enrollment.runtimeOID, cmd.enrollment.runtimeName)
	}
	if err = w.tx.QueryRow(ctx, query, args...).Scan(&cost); err != nil {
		return cmd.entryError(err)
	}
	rows, reads := 12, 32
	if cmd.enrollment != nil && cmd.enrollment.policy.repo.fullContract == nil {
		rows, reads = 16, 40
	}
	if cost.Rows < rows || cost.Rows > b.RemainingRows() || cost.Reads < reads || cost.Reads > b.RemainingReads() ||
		(len(c.group.AccessLabels) == 0 && cost.Rows != rows) {
		return kaname.ErrSourceUnconfirmed
	}
	return chargeNativePolicyBudget(b, cost.Rows, cost.Reads)
}

func (cmd *groupCreationCommand) apply(ctx context.Context, w *plannedSemanticWriteTx) error {
	c := cmd.census
	life := c.held.source.lifetime
	if !w.validActor(c.actor) || !life.valid(w.authorityWriteTx, w.bundle) {
		return kaname.ErrSourceUnconfirmed
	}
	b := c.held.source.budget
	if err := prepareOperationCreation(ctx, w.tx, b); err != nil {
		return err
	}
	var result struct {
		Group struct {
			ID           domain.GroupID     `json:"id"`
			AccountID    domain.AccountID   `json:"account_id"`
			Name         domain.GroupName   `json:"name"`
			Description  domain.Description `json:"description"`
			Labels       domain.Labels      `json:"labels"`
			AccessLabels domain.Labels      `json:"access_labels"`
			CreatedAt    time.Time          `json:"created_at"`
		}
		DecisionAt  time.Time `json:"decision_at"`
		Rows, Reads int
	}
	if err := chargeNativePolicyBudget(b, 0, 1); err != nil {
		return err
	}
	query := `SELECT kaname._authority_group_create_apply_v1($1,$2,$3)`
	args := []any{life.at, b.RemainingRows(), b.RemainingReads()}
	if cmd.enrollment != nil {
		query = `SELECT kaname.authority_group_create_apply_v1($1,$2,$3,$4::oid,$5)`
		args = append(args, cmd.enrollment.runtimeOID, cmd.enrollment.runtimeName)
	}
	if err := w.tx.QueryRow(ctx, query, args...).Scan(&result); err != nil {
		return cmd.entryError(err)
	}
	g := result.Group
	if result.Rows < 12 || result.Rows > b.RemainingRows() || result.Reads < 16 || result.Reads > b.RemainingReads() ||
		(len(c.group.AccessLabels) == 0 && (result.Rows != 12 || result.Reads != 16)) ||
		!result.DecisionAt.Equal(life.at) || g.ID != c.group.ID || g.AccountID != c.group.AccountID ||
		g.Name != c.group.Name || g.Description != c.group.Description || !g.CreatedAt.Equal(life.at) ||
		g.AccessLabels == nil || !maps.Equal(g.AccessLabels, c.group.AccessLabels) ||
		g.Labels == nil || !maps.Equal(g.Labels, c.group.Labels) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(b, result.Rows, result.Reads); err != nil {
		return err
	}
	cmd.created = domain.Group{ID: g.ID, AccountID: g.AccountID, Name: g.Name, Description: g.Description, Labels: g.Labels, AccessLabels: g.AccessLabels, CreatedAt: g.CreatedAt}
	return ctx.Err()
}
