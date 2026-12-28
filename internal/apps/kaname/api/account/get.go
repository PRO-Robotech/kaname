// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

// get.go — GetAccountUseCase. Sync read.

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// GetAccountUseCase читает Account по id.
type GetAccountUseCase struct {
	repo Repo
	// relations — FGA relation-Check port resolving the caller's v_get grant on
	// account:<id> (Design B). nil → fail-closed (every non-cluster-admin Get is
	// hidden); production wiring always injects it via WithRelationStore.
	relations   clients.RelationStore
	workloadFed ExternalIssuerStore
}

// NewGetAccountUseCase создает use-case.
func NewGetAccountUseCase(r Repo) *GetAccountUseCase {
	return &GetAccountUseCase{repo: r}
}

// WithWorkloadFederation wires the R4 external issuer store used when
// Account.Get requests include_external_issuers=true.
func (u *GetAccountUseCase) WithWorkloadFederation(store ExternalIssuerStore) *GetAccountUseCase {
	u.workloadFed = store
	return u
}

// externalIssuersPage returns a deterministic page of account-scoped external
// issuers after Account.Get has already authorized v_get on the account,
// binding the pagination cursor to caller + query and restricting active
// binding counts to ServiceAccounts visible via SAKey.List (ADR-0006).
func (u *GetAccountUseCase) externalIssuersPage(
	ctx context.Context,
	accountID domain.AccountID,
	providerID string,
	pageSize int64,
	pageToken string,
) (*iamv1.ExternalIssuerPage, error) {
	if pageSize < 0 || pageSize > 200 {
		return nil, shared.InvalidArg("external_issuers_page_size", "must be in [0..200]")
	}
	effectiveSize := int(pageSize)
	if effectiveSize == 0 {
		effectiveSize = 50
	}
	cursorScope := externalIssuerCursorScopeFromContext(ctx, string(accountID), providerID, effectiveSize)
	afterID, err := cursorScope.decode(pageToken)
	if err != nil {
		return nil, err
	}
	if u.workloadFed == nil {
		return nil, status.Error(codes.Unavailable, "workload federation store unavailable")
	}
	items, nextLastID, err := u.workloadFed.ListExternalIssuers(ctx, string(accountID), providerID, effectiveSize, afterID)
	if err != nil {
		return nil, mapWorkloadFedErr(err)
	}
	if err := u.filterExternalIssuerBindingsBySAKeyListVisibility(ctx, items); err != nil {
		return nil, err
	}
	return externalIssuersToPb(items, cursorScope.encode(nextLastID)), nil
}

// WithRelationStore wires the FGA client used to authorize the read via the
// verb-bearing `v_get` relation on account:<id> (+ cluster-admin short-circuit).
// Mirrors ListAccountsUseCase / GetRoleUseCase. Without it a non-cluster-admin
// Get fails closed (NotFound).
func (u *GetAccountUseCase) WithRelationStore(relations clients.RelationStore) *GetAccountUseCase {
	u.relations = relations
	return u
}

// Execute — синхронное чтение. Строка вне формы идентификатора аккаунта
// (распознаватель `shared.ValidateAccountID`, Р10 kaname#1052) →
// InvalidArgument; годная формой, но несуществующая → NotFound.
//
// Authz (Design B, D-6/D-9): the caller must hold `v_get` on account:<id>
// (owner-binding materializes it for the owner; an explicit `iam.account.get`
// grant materializes it for a delegate) OR be a cluster-admin. A non-authorized
// caller (incl. anonymous) → NotFound (hide existence; never PermissionDenied —
// no enumeration). Replaces the legacy owner-only `IsSelf(OwnerUserID)` gate that
// produced the "granted invitee → 404" bug.
func (u *GetAccountUseCase) Execute(ctx context.Context, id domain.AccountID) (domain.Account, error) {
	if err := shared.ValidateAccountID(string(id)); err != nil {
		return domain.Account{}, err
	}
	view, err := shared.OpenResourceRead(ctx, u.repo, u.relations, nil)
	if err != nil {
		return domain.Account{}, err
	}
	defer view.Close(ctx)

	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return domain.Account{}, shared.MapRepoErr(err)
	}
	if !ok || !login.Allows(id) {
		return domain.Account{}, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", id))
	}

	rd, err := view.Repo.Reader(ctx)
	if err != nil {
		return domain.Account{}, shared.MapRepoErr(err)
	}
	defer func() { _ = rd.Rollback(ctx) }()

	a, err := rd.Accounts().Get(ctx, id)
	if err != nil {
		return domain.Account{}, shared.MapRepoErr(err)
	}
	allowed, azErr := authzguard.AllowsVGet(ctx, view.Relations, "account", string(id))
	if azErr != nil {
		// The read gate could not be evaluated. Not a denial, and above all not
		// "does not exist" — say so, and let the client retry.
		return domain.Account{}, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	if !allowed {
		return domain.Account{}, shared.MapRepoErr(iamerr.Wrapf(iamerr.ErrNotFound, "Account %s not found", id))
	}
	return a, nil
}
