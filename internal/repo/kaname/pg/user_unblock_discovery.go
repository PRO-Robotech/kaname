// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// The RR snapshot declares questions. Only the signed hold and the current
// sources read under it can supply the later decision.
func (p *UserUnblockWriter) discover(ctx context.Context, tx pgx.Tx, command userUnblockCommand, budget *relverdict.AdministrativeReadBudget) (*policyPlan, userUnblockPhysicalScope, error) {
	held := &userUnblockHeldSources{tx: tx, bundle: p.policy.bundle, budget: budget,
		target: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(command.target)}}
	if err := held.discoverScope(ctx); err != nil {
		return nil, userUnblockPhysicalScope{}, err
	}
	if held.scope.Home != command.home {
		return nil, userUnblockPhysicalScope{}, kaname.ErrSourceUnconfirmed
	}
	if err := held.discoverGrantSources(ctx); err != nil {
		return nil, userUnblockPhysicalScope{}, err
	}
	questions, roles, err := held.issuerQuestions(command.actor)
	if err != nil {
		return nil, userUnblockPhysicalScope{}, err
	}
	plan, err := p.policy.discoverPolicyPlanWithRows(ctx, tx, policyWriteRequest{
		actor: command.actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: questions,
		mutationSubjects: []domain.Subject{held.target}, readRoles: roles,
	}, 0, budget)
	return plan, held.scope, err
}

func (s *userUnblockHeldSources) discoverScope(ctx context.Context) error {
	if err := chargeNativePolicyBudget(s.budget, 1, 3); err != nil {
		return err
	}
	// Use the time of the first statement that acquires the RR snapshot.
	// The membership mirror can add visibility only for an existing home row.
	// For BLOCKED the full membership and owner coordinates are needed.
	const query = `
SELECT u.invite_status,coalesce(u.account_id,''),u.xmin::text,encode(sha256(record_send(u)),'hex'),statement_timestamp(),
       (SELECT coalesce(jsonb_agg(to_jsonb(m)),'[]') FROM (
          SELECT m.account_id AS account,m.state,
                 coalesce(m.account_id=u.account_id AND (m.state<>'ACTIVE' OR m.invited_by IS DISTINCT FROM u.invited_by),false) AS home_sync
          FROM ONLY kaname.memberships m WHERE m.user_id=u.id
            AND (u.invite_status='BLOCKED' OR m.account_id=u.account_id)
          LIMIT $2) m),
       (SELECT coalesce(jsonb_agg(to_jsonb(a)),'[]') FROM (
          SELECT a.id,true AS owns FROM ONLY kaname.accounts a WHERE a.owner_user_id=u.id
            AND (u.invite_status='BLOCKED' OR a.id=u.account_id)
          LIMIT $2) a)
FROM ONLY kaname.users u WHERE u.id=$1 AND u.external_id<>'' AND u.invite_status IN ('BLOCKED','ACTIVE')`
	limit := min(1024, s.budget.RemainingRows())
	var memberships, accounts json.RawMessage
	err := s.tx.QueryRow(ctx, query, s.target.ID, limit+1).Scan(
		&s.scope.Status, &s.scope.Home, &s.scope.TargetImage.Xmin, &s.scope.TargetImage.SHA256, &s.cutoff, &memberships, &accounts)
	if errors.Is(err, pgx.ErrNoRows) {
		return kaname.ErrSourceUnconfirmed
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(memberships, &s.scope.Memberships) != nil || json.Unmarshal(accounts, &s.scope.Accounts) != nil || s.cutoff.IsZero() {
		return kaname.ErrSourceUnconfirmed
	}
	if s.scope.rowCount() > limit {
		return kaname.ErrSourceReadLimit
	}
	return chargeNativePolicyBudget(s.budget, s.scope.rowCount(), 0)
}

func (s *userUnblockHeldSources) discoverGrantSources(ctx context.Context) error {
	if s.scope.Status == domain.InviteStatusActive {
		return s.captureActiveDisclosure(ctx)
	}
	reader := &serviceAccountRestoreReader{readTx: readTx{tx: s.tx}, budget: s.budget}
	var err error
	s.population, err = grantsource.CaptureUserUnblockPopulation(ctx, reader, s.target, s.cutoff)
	if err != nil {
		return err
	}
	s.owned, err = readRestoreRegistrationOwners(ctx, s.tx, s.bundle, s.target, s.budget, func(domain.AccountID) error { return nil })
	if err != nil {
		return err
	}
	if err = chargeNativePolicyBudget(s.budget, 1, 1); err != nil {
		return err
	}
	s.cluster, err = readRestoreClusterGrant(ctx, s.tx, s.target)
	if err != nil {
		return err
	}
	return s.captureDisclosure(ctx)
}

func (s *userUnblockHeldSources) captureActiveDisclosure(ctx context.Context) error {
	home, err := activeUnblockNewMembership(s.scope)
	if err != nil || home == "" {
		return err
	}
	return s.captureDisclosure(ctx)
}

// Every authored and folded binding effect is scoped to its actual carrier.
// Folded effects may need scope/CreateBinding even if the role itself can be
// granted through BindRole. The same census is regenerated after Hold.
func (s *userUnblockHeldSources) issuerQuestions(actor domain.Subject) (*nativePolicyQuestions, []domain.RoleID, error) {
	q := newNativePolicyQuestions()
	if err := q.add(actor, "identity_suspender", "iam_user", string(s.target.ID)); err != nil {
		return nil, nil, err
	}
	if s.scope.Status == domain.InviteStatusActive {
		home, err := activeUnblockNewMembership(s.scope)
		if err == nil && home != "" && !slices.Contains(s.disclosedAccounts, home) {
			err = q.scopeAdmin(actor, domain.ScopeAnchor{Type: "account", ID: string(home)})
		}
		return q, nil, err
	}
	var roles []domain.RoleID
	for _, source := range s.population.Bindings {
		b := source.Binding
		if b.ExpiresAt != nil && !b.ExpiresAt.After(s.cutoff) {
			continue
		}
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		if source.Role == nil {
			if err := declareUserUnblockDirect(q, actor, scope); err != nil {
				return nil, nil, err
			}
			continue
		}
		if err := q.binding(actor, scope, source.Role.ID); err != nil {
			return nil, nil, err
		}
		if source.CapabilityVersion == 1 {
			_, caps, err := domain.SplitGrantCapabilityRules(source.Role.Rules)
			if err != nil {
				return nil, nil, err
			}
			if err = q.accessLabelCapabilities(actor, scope, caps); err != nil {
				return nil, nil, err
			}
		}
		roles = append(roles, source.Role.ID)
	}
	if err := s.owned.declare(actor, q); err != nil {
		return nil, nil, err
	}
	if s.cluster.restoresAdmin(s.cutoff) {
		if err := declareUserUnblockDirect(q, actor, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}); err != nil {
			return nil, nil, err
		}
	}
	for _, a := range s.scope.Accounts {
		if a.Owns {
			if err := declareUserUnblockDirect(q, actor, domain.ScopeAnchor{Type: "account", ID: string(a.ID)}); err != nil {
				return nil, nil, err
			}
		}
	}
	implicit, err := userUnblockImplicitAccountEffects(s.scope, s.disclosedAccounts)
	if err != nil {
		return nil, nil, err
	}
	for _, account := range implicit {
		if err = q.scopeAdmin(actor, domain.ScopeAnchor{Type: "account", ID: string(account)}); err != nil {
			return nil, nil, err
		}
	}
	slices.Sort(roles)
	return q, slices.Compact(roles), nil
}

func declareUserUnblockDirect(q *nativePolicyQuestions, actor domain.Subject, scope domain.ScopeAnchor) error {
	if err := q.scopeAdmin(actor, scope); err != nil {
		return err
	}
	return q.createBinding(actor, scope)
}

func (s *userUnblockHeldSources) requireIssuerQuestions(actor domain.Subject, plan *policyPlan) error {
	q, roles, err := s.issuerQuestions(actor)
	if err != nil {
		return err
	}
	if plan.native == nil {
		return kaname.ErrSourceUnconfirmed
	}
	for root := range q.roots {
		if _, ok := plan.native.questions[root]; !ok {
			return kaname.ErrAuthorityClassificationChanged
		}
	}
	for _, role := range roles {
		if !plan.guards["role:"+string(role)] {
			return kaname.ErrAuthorityClassificationChanged
		}
	}
	return nil
}

func (s *userUnblockHeldSources) matchesDiscovery(expected userUnblockPhysicalScope) bool {
	return s.scope.TargetImage == expected.TargetImage && s.scope.Home == expected.Home && s.scope.Status == expected.Status
}
