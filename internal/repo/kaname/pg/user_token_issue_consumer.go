// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// Одна подготовка адресована конкретной попытке и конкретному образу. Ни
// время, ни разрешение Grant не передаются вызывающим как часть подготовки.
type userTokenIssueConsumer struct {
	authority          *userTokenIssueAuthority
	writer             *authorityWriteTx
	storage            *userTokenIssueStorage
	imageAndGeneration []any
}

const userTokenIssuePrewaitSQL = `SELECT kaname.authority_user_token_issue_prewait_v1(` +
	issueOAuthClientImageParameters + `,$17,$18,$19,$20,$21)`

func (s *userTokenIssueStorage) bindConsumer(ctx context.Context, issuer *UserTokenIssueWriter, w *authorityWriteTx, a *userTokenIssueAuthority,
	row domain.UserOAuthClient) (*userTokenIssueConsumer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || w == nil || w.writeTx == nil || w.closed || s.tx == nil || w.tx != s.tx ||
		s.reserved || s.emitted || s.budget == nil || a == nil || s.actor != a.actor || s.owner != a.owner ||
		row.UserID != s.owner || row.ID != s.credential || w.fence.mode != kaname.AuthorityFenceGlobal ||
		issuer == nil || issuer.role == nil || issuer.role.policy == nil || issuer.role.policy.repo == nil ||
		issuer.role.policy.bundle != a.bundle {
		return nil, kaname.ErrSourceUnconfirmed
	}
	repo := issuer.role.policy.repo
	if issuer.gen1 {
		if repo.fullContract != nil || issuer.revision != 0 || issuer.digest != "" {
			return nil, kaname.ErrSourceUnconfirmed
		}
	} else if !repo.fullContractMatches(a.bundle) || !repo.fullContract.profile.MatchesPublication(issuer.revision, issuer.digest) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if actor, ok := authzguard.PrincipalSubject(ctx); !ok || actor != string(a.actor.Type)+":"+string(a.actor.ID) {
		return nil, iamerr.ErrPermissionDenied
	}
	// В обе фазы входят signed frame, три-четыре private tables, пара LOGIN,
	// head и watermark, образ строки и индексные ключи credential и аудита.
	if err := chargeNativePolicyBudget(s.budget, 384, 428); err != nil {
		return nil, err
	}
	args, err := s.imageArgs(row)
	if err != nil {
		return nil, err
	}
	id := a.bundle.Identity()
	args = append(args, id.ModelID, id.CatalogID, id.ProjectorVersion, issuer.revision, issuer.digest)
	if _, err := w.tx.Exec(ctx, userTokenIssuePrewaitSQL, args...); err != nil {
		return nil, err
	}
	s.reserved = true
	return &userTokenIssueConsumer{authority: a, writer: w, storage: s, imageAndGeneration: args}, nil
}

// protectPolicyPlan назначает окончательные часы и удерживает оба вопроса.
// Закрытая команда заново проверяет целевой образ и источник. Она потребляет
// receipt и пишет строку с аудитом в одной SQL-команде на этой же TX.
func (c *userTokenIssueConsumer) apply(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || c.authority == nil || c.writer == nil || c.storage == nil || c.storage.budget == nil ||
		c.writer.producerBudget != c.storage.budget || c.writer.writeTx == nil || c.writer.tx != c.storage.tx ||
		!c.storage.reserved || c.storage.emitted {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(c.storage.budget, 80, 120); err != nil {
		return err
	}
	if err := c.authority.evaluate(ctx, c.writer); err != nil {
		return err
	}
	const apply = `SELECT kaname.authority_user_token_issue_execute_v1(` + issueOAuthClientImageParameters +
		`,$17,$18,$19,$20,$21,$22,$23)`
	remaining := c.storage.budget.RemainingRows()
	if remaining < 64 {
		return kaname.ErrSourceReadLimit
	}
	var used int
	err := c.writer.tx.QueryRow(ctx, apply, append(c.imageAndGeneration, c.writer.fence.decisionAt, remaining)...).Scan(&used)
	if err != nil {
		return err
	}
	if used < 64 || used > remaining {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(c.storage.budget, used, 0); err != nil {
		return err
	}
	c.storage.emitted = true
	return ctx.Err()
}
