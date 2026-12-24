// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// membershipAccessLogin carries the references from one authenticated human
// request. A retry or deferred command must retain this same login.
type membershipAccessLogin struct {
	actor    domain.UserID
	session  domain.HumanSessionID
	issuance string
	account  domain.AccountID
	scope    domain.OperationScope
}

func resolveMembershipAccessLogin(ctx context.Context, sessions authzguard.OperationSessions, account domain.AccountID) (membershipAccessLogin, error) {
	var empty membershipAccessLogin
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if !domain.IsAccountID(string(account)) {
		return empty, status.Error(codes.InvalidArgument, "invalid account ID")
	}
	if !callerorigin.IsPresentedCredential(ctx) && !edgecredential.CompleteReferences(ctx) {
		ctx = edgecredential.From(ctx)
	}
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return empty, err
	}
	if principal.Type != "user" || (!callerorigin.IsPresentedCredential(ctx) && !edgecredential.CompleteReferences(ctx)) {
		return empty, authzguard.PermissionDenied()
	}
	if _, ok := callerorigin.CredentialIDFrom(ctx); !ok {
		return empty, authzguard.PermissionDenied()
	}
	login, ok, err := authzguard.ResolveOperationLogin(ctx, sessions)
	if err != nil {
		return empty, unavailableOperationProof()
	}
	if !ok || login.Principal.Type != principal.Type || login.Principal.ID != principal.ID {
		return empty, authzguard.PermissionDenied()
	}
	l := membershipAccessLogin{actor: domain.UserID(principal.ID), session: login.Session,
		issuance: login.CredentialID, account: account, scope: login.Scope}
	if !l.valid() {
		return empty, authzguard.PermissionDenied()
	}
	return l, nil
}

func (l membershipAccessLogin) valid() bool {
	_, validSession := domain.ParseHumanSessionID(string(l.session))
	return l.actor != "" && validSession && l.issuance != "" &&
		domain.IsAccountID(string(l.account)) && l.scope.Allows(l.account)
}

// current runs on the protected transaction after it has locked the login,
// factor, revocation and account witnesses and then sampled at. A stored
// command must separately compare its admission stamp to the original login.
func (l membershipAccessLogin) current(ctx context.Context, tx pgx.Tx, at time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !l.valid() || tx == nil || at.IsZero() {
		return false, nil
	}
	scope := "account"
	if l.scope.Global {
		scope = "global"
	}
	var live bool
	err := tx.QueryRow(ctx, `SELECT kaname.membership_access_session_current($1,$2,$3,$4,$5,$6)`,
		string(l.actor), string(l.session), l.issuance, string(l.account), scope, at).Scan(&live)
	if err != nil {
		return false, unavailableOperationProof()
	}
	return live, nil
}
