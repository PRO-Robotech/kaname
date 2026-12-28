// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type enrolledGroupCreation struct {
	login             *RolePolicyWriters
	accessLabelsReady bool
}

type groupCreationAttempt struct {
	*policyLeaseTx
	command groupCreationCommand
}

func (a *groupCreationAttempt) Commit(ctx context.Context) error {
	a.command.census.held.source.lifetime.close()
	return a.policyLeaseTx.Commit(ctx)
}
func (a *groupCreationAttempt) Rollback(ctx context.Context) error {
	a.command.census.held.source.lifetime.close()
	return a.policyLeaseTx.Rollback(ctx)
}
func (w *enrolledGroupCreation) CreateGroup(ctx context.Context, g domain.Group, actor domain.Subject) (domain.Group, error) {
	if w == nil || w.login == nil || w.login.policy == nil {
		return domain.Group{}, iamerr.ErrUnavailable
	}
	if (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) ||
		actor.Validate() != nil || !nativeQuestionToken(string(actor.ID)) || actor != grantpolicy.Actor(ctx) {
		return domain.Group{}, iamerr.ErrUnauthenticated
	}
	if len(g.AccessLabels) != 0 && !w.accessLabelsReady {
		return domain.Group{}, iamerr.Wrapf(iamerr.ErrUnavailable, "Protected group creation writer unavailable")
	}
	g.Labels, g.AccessLabels = maps.Clone(g.Labels), maps.Clone(g.AccessLabels)
	var result domain.Group
	err := executePreparedAttempts(ctx, func(ctx context.Context) (*groupCreationAttempt, error) {
		policy := w.login.policy
		conn, err := policy.repo.master.Acquire(ctx)
		if err != nil {
			return nil, err
		}
		c, err := stageGroupCreationCensus(ctx, policy.repo, conn.Conn(), policy.bundle, g, actor, preparedAdministrativeReadBudget(ctx), policy.repo.fullContract == nil)
		if err != nil {
			conn.Release()
			return nil, err
		}
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			c.held.source.lifetime.close()
			conn.Release()
			return nil, err
		}
		return &groupCreationAttempt{policyLeaseTx: &policyLeaseTx{Tx: tx, conn: conn}, command: groupCreationCommand{census: c, enrollment: w.login}}, nil
	}, func(ctx context.Context, a *groupCreationAttempt) error {
		if err := a.command.census.checkGrantInTransaction(ctx, a.Tx, &a.command); err != nil {
			// A complete, rechecked issuer cohort cannot gain a missing Grant by retrying.
			if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
				return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
			}
			return err
		}
		result = a.command.created
		return shared.RecordOperationEffect(ctx, a.Tx)
	})
	if err != nil {
		if errors.Is(err, iamerr.ErrAborted) {
			return domain.Group{}, err
		}
		var pgerr *pgconn.PgError
		if errors.As(err, &pgerr) {
			switch pgerr.ConstraintName {
			case "group_create_inactive_actor":
				return domain.Group{}, iamerr.ErrPermissionDenied
			case "group_create_apply":
				return domain.Group{}, iamerr.Wrapf(iamerr.ErrPermissionDenied, "Apply access label authority denied")
			}
			switch pgerr.Code {
			case "23505":
				return domain.Group{}, mapErr(err, "", string(g.Name))
			case "23503":
				return domain.Group{}, mapErr(err, "", string(g.AccountID))
			case "42501", "54000", "P1036":
				return domain.Group{}, errors.Join(iamerr.ErrUnavailable, err)
			}
		}
		if errors.Is(err, kaname.ErrAuthorityClassificationChanged) || errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) || errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
			return domain.Group{}, errors.Join(iamerr.ErrUnavailable, err)
		}
		return domain.Group{}, err
	}
	return result, nil
}
