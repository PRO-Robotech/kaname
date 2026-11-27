// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type GroupCreationCarrierProbe struct {
	Pending      bool
	Authored     domain.Rules
	SelectorRows int
	Recipients   []domain.Subject
}

// The optional observer commits on a different connection after RR closes.
// The original lease enters the typed group fence before repeating the census.
func ProbeGroupCreationCensus(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, group domain.Group, actor domain.Subject, afterStage func()) (map[string]GroupCreationCarrierProbe, error) {
	lease, err := repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	c, err := stageGroupCreationCensus(ctx, nil, lease.Conn(), bundle, group, actor, &relverdict.AdministrativeReadBudget{}, false)
	if err != nil {
		return nil, err
	}
	defer c.held.source.lifetime.close()
	result := make(map[string]GroupCreationCarrierProbe)
	for _, carrier := range c.held.bindings {
		key := resourceSourceKey{kind: resourceSourceRoleSelectors, typ: "role", id: string(carrier.binding.Role.ID)}
		rows, captured := c.held.source.entries[key]
		if !captured {
			return nil, kaname.ErrSourceUnconfirmed
		}
		result[carrier.binding.SourceID] = GroupCreationCarrierProbe{Pending: carrier.pending, Authored: carrier.authoredRules, SelectorRows: len(rows), Recipients: carrier.binding.Subjects}
	}
	if afterStage != nil {
		afterStage()
	}
	tx, err := lease.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	in := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityGroup, Bundle: bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
	w, err := repo.enterAuthority(ctx, tx, in, []byte("[]"), in.Plan.Mode, nil, false, "participant")
	if err != nil {
		return nil, err
	}
	return result, c.recheckBeforeDecision(ctx, w)
}

// The FULL decision probe always rolls the group transaction back, including
// its private protocol rows. The business API cannot consume this result.
func ProbeGroupCreationGrant(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, group domain.Group, actor domain.Subject) error {
	conn, err := repo.master.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	c, err := stageGroupCreationCensus(ctx, repo, conn.Conn(), bundle, group, actor, &relverdict.AdministrativeReadBudget{}, false)
	if err != nil {
		return err
	}
	defer c.held.source.lifetime.close()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	return c.checkGrantInTransaction(ctx, tx, nil)
}

// Run the private command on the given physical login and always roll back
// on error. The integration fixture supplies the schema owner for positive
// custody and the ordinary runtime login to test its actual ACL.
func ProbeGroupCreationCommand(ctx context.Context, repo, login *Repository, bundle *granteffect.Bundle, group domain.Group, actor domain.Subject, commit bool) (domain.Group, error) {
	conn, err := login.master.Acquire(ctx)
	if err != nil {
		return domain.Group{}, err
	}
	defer conn.Release()
	c, err := stageGroupCreationCensus(ctx, repo, conn.Conn(), bundle, group, actor, &relverdict.AdministrativeReadBudget{}, false)
	if err != nil {
		return domain.Group{}, err
	}
	defer c.held.source.lifetime.close()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return domain.Group{}, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	cmd := groupCreationCommand{census: c}
	if err = c.checkGrantInTransaction(ctx, tx, &cmd); err != nil {
		return domain.Group{}, err
	}
	if commit {
		if err = tx.Commit(ctx); err != nil {
			return domain.Group{}, err
		}
	}
	return cmd.created, ctx.Err()
}
