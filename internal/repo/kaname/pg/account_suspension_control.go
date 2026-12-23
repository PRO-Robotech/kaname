// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AccountSuspensionControl is separate from the ordinary Account reader:
// only these decisions can target a suspended account.
type AccountSuspensionControl struct {
	policy   AccountAccessPolicy
	sessions *HumanSessionRepo
	terminal operations.Repo
}

func NewAccountSuspensionControl(ctx context.Context, repo *Repository, bundle *granteffect.Bundle, ops *OperationRepo) (*AccountSuspensionControl, error) {
	if repo == nil || bundle == nil {
		return nil, accessUnavailable()
	}
	writers, err := NewGrantPolicyWriters(ctx, repo, bundle)
	if err != nil {
		return nil, err
	}
	return BindAccountSuspensionControl(ctx, ops, func(ctx context.Context) (context.Context, *GrantPolicyWriters, error) {
		return ctx, writers, nil
	})
}

// AccountAccessPolicy resolves the authority generation pinned by the caller.
type AccountAccessPolicy func(context.Context) (context.Context, *GrantPolicyWriters, error)

// BindAccountSuspensionControl runs once during startup. Every subsequent
// decision revalidates the pin, including the detached completion.
func BindAccountSuspensionControl(ctx context.Context, ops *OperationRepo, policy AccountAccessPolicy) (*AccountSuspensionControl, error) {
	if ops == nil || policy == nil || ops.suspension != nil {
		return nil, accessUnavailable()
	}
	_, writers, err := policy(ctx)
	if err != nil {
		return nil, err
	}
	if writers == nil || writers.repo == nil || writers.repo.master != ops.pool {
		return nil, accessUnavailable()
	}
	// Fail closed on a partially applied migration or an overprivileged
	// runtime. Only the signed command entry may modify these tables.
	var ready bool
	err = ops.pool.QueryRow(ctx, `SELECT
 has_function_privilege(current_user,'kaname.account_reconcile_scopes(jsonb)','EXECUTE') AND
 has_function_privilege(current_user,'kaname.authority_cluster_binding_finalize_v4(text,integer,integer)','EXECUTE') AND
 has_function_privilege(current_user,'kaname.account_access_lock(text,text,text,boolean)','EXECUTE') AND
 has_function_privilege(current_user,'kaname.account_access_command(text,text,text,bytea,boolean,bigint,text,bytea,text)','EXECUTE') AND
 has_function_privilege(current_user,'kaname.account_access_receipt_target(text,text)','EXECUTE') AND
 NOT EXISTS (SELECT FROM unnest(ARRAY[
   'kaname.authority_account_access_state','kaname.authority_account_access_commands',
   'kaname.authority_account_access_events']) t(name)
 WHERE has_table_privilege(current_user,t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 OR has_any_column_privilege(current_user,t.name,'SELECT,INSERT,UPDATE'))`).Scan(&ready)
	if err != nil || !ready {
		return nil, accessUnavailable()
	}
	c := &AccountSuspensionControl{policy: policy, sessions: ops.sessions, terminal: ops.FullRepo}
	ops.suspension = c
	return c, nil
}

type accountAccessGate struct {
	actor      domain.UserID
	session    domain.HumanSessionID
	changing   bool
	state      domain.AccountAccessStatus
	owner      bool
	generation string
}

func accessDenied() error { return status.Error(codes.PermissionDenied, "permission denied") }
func accessUnavailable() error {
	return status.Error(codes.Unavailable, "account access control unavailable")
}

func (c *AccountSuspensionControl) login(ctx context.Context, id domain.AccountID, changing bool) (accountAccessGate, error) {
	var g accountAccessGate
	if !domain.IsAccountID(string(id)) {
		return g, status.Error(codes.InvalidArgument, "invalid account ID")
	}
	login, ok, err := authzguard.ResolveOperationLogin(ctx, c.sessions)
	if err != nil {
		return g, accessUnavailable()
	}
	if !ok || login.Principal.Type != "user" || login.Principal.ID == "" || login.Session == "" || !login.Scope.Allows(id) {
		return g, accessDenied()
	}
	acr := "1"
	if changing {
		acr = "2"
	}
	if _, err = authzguard.RequirePublicPrincipalACR(ctx, acr); err != nil {
		return g, err
	}
	g.actor, g.session, g.changing = domain.UserID(login.Principal.ID), login.Session, changing
	g.state.Account = id
	return g, nil
}

func (g *accountAccessGate) lock(ctx context.Context, tx pgx.Tx) error {
	var changed *time.Time
	err := tx.QueryRow(ctx, `SELECT is_owner,is_suspended,current_revision,last_change,instance::text
    FROM kaname.account_access_lock($1,$2,$3,$4)`, string(g.actor), string(g.session), string(g.state.Account), g.changing).Scan(&g.owner, &g.state.Suspended, &g.state.Revision, &changed, &g.generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return accessDenied()
	}
	if err != nil {
		return err
	}
	g.state.ChangedAt = time.Time{}
	if changed != nil {
		g.state.ChangedAt = changed.UTC()
	}
	return nil
}

// Open a fresh decision for every attempt, including a retry. The native
// relation and the login must both be valid at the post-lock policy clock.
func (c *AccountSuspensionControl) open(ctx context.Context, g *accountAccessGate) (*semanticAuthorityWriteTx, error) {
	ctx, writers, err := c.policy(ctx)
	if err != nil {
		return nil, err
	}
	if ctx == nil || writers == nil || writers.repo == nil || writers.repo.master != c.sessions.pool {
		return nil, accessUnavailable()
	}
	id := g.state.Account
	object := "account:" + string(id)
	const relation = "identity_suspender"
	intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityResource, Bundle: writers.bundle,
		Plan:   kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceAccounts, Accounts: []domain.AccountID{id}},
		Owners: []kaname.AuthorityOwnerRef{{Kind: "account", ID: string(id)}}}
	read := kaname.SemanticReadIntent{Actor: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(g.actor)},
		Native: []kaname.SemanticNativeQuestion{{Relation: relation, Object: object}}}
	request, err := semanticReadRequest(intent, read)
	if err != nil {
		return nil, err
	}
	request.suspension = g
	opened, err := writers.openPolicyWriter(ctx, request)
	if err != nil {
		return nil, err
	}
	w := opened.(*semanticAuthorityWriteTx)
	active, err := accountAccessSessionCurrent(ctx, w.tx, g.actor, g.session, id, w.fence.decisionAt, g.changing)
	if err == nil && active && (g.changing || !g.owner) {
		active, err = w.SemanticRelationChecker().Check(ctx, "user:"+string(g.actor), relation, object)
	}
	if err != nil || !active {
		_ = w.Rollback(context.WithoutCancel(ctx))
		if err != nil {
			return nil, err
		}
		return nil, accessDenied()
	}
	return w, nil
}

func (c *AccountSuspensionControl) AccountAccessStatus(ctx context.Context, id domain.AccountID) (domain.AccountAccessStatus, error) {
	var empty domain.AccountAccessStatus
	g, err := c.login(ctx, id, false)
	if err != nil {
		return empty, err
	}
	w, err := c.open(ctx, &g)
	if err != nil {
		return empty, accessPublicError(err)
	}
	if err = w.Rollback(context.WithoutCancel(ctx)); err != nil {
		return empty, accessUnavailable()
	}
	return g.state, nil
}
