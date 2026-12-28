// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grant_delegation

import (
	"context"
	"reflect"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// WithRevokeAuthorityWriter включает staged каскад. Явно настроенный nil
// закрывает путь; отсутствие настройки сохраняет прежний legacy режим.
func (u *RevokeGrantDelegationUseCase) WithRevokeAuthorityWriter(f kaname.GrantDelegationRevokeWriterFactory) *RevokeGrantDelegationUseCase {
	if value := reflect.ValueOf(f); value.Kind() == reflect.Pointer && value.IsNil() {
		f = nil
	}
	u.revokeAuthorityWriter = f
	u.revokeAuthorityConfigured = true
	return u
}

func (u *RevokeGrantDelegationUseCase) stagedRevokeOnce(ctx context.Context, id domain.GrantDelegationID, by domain.GrantDelegationActor, actor string) (_ domain.GrantDelegation, resultErr error) {
	w, err := u.openStagedRevoke(ctx, id)
	if err != nil {
		return domain.GrantDelegation{}, err
	}
	committed := false
	defer func() {
		if !committed {
			resultErr = shared.RollbackOperationAttempt(ctx, w, resultErr)
		}
	}()
	d, err := applyStagedRevoke(ctx, w, id, by, actor)
	if err != nil {
		return domain.GrantDelegation{}, err
	}
	if err = w.Commit(ctx); err != nil {
		return domain.GrantDelegation{}, err
	}
	committed = true
	return d, nil
}

func (u *RevokeGrantDelegationUseCase) stagedRevoke(ctx context.Context, id domain.GrantDelegationID, by domain.GrantDelegationActor, actor string, executor kaname.PreparedWriteExecutor) (domain.GrantDelegation, error) {
	var d domain.GrantDelegation
	err := executor.ExecutePreparedWrite(ctx, func(ctx context.Context) (kaname.Writer, error) {
		return u.openStagedRevoke(ctx, id)
	}, func(ctx context.Context, w kaname.Writer) error {
		prepared, ok := w.(kaname.GrantDelegationRevokeWriter)
		if !ok {
			return kaname.ErrInvalidAuthorityFencePlan
		}
		var err error
		d, err = applyStagedRevoke(ctx, prepared, id, by, actor)
		return err
	})
	return d, err
}

func (u *RevokeGrantDelegationUseCase) openStagedRevoke(ctx context.Context, id domain.GrantDelegationID) (kaname.GrantDelegationRevokeWriter, error) {
	f := u.revokeAuthorityWriter
	if f == nil {
		return nil, authzguard.AuthzBackendUnavailable()
	}
	return f.GrantDelegationRevokeWriter(ctx, id)
}

func applyStagedRevoke(ctx context.Context, w kaname.GrantDelegationRevokeWriter, id domain.GrantDelegationID, by domain.GrantDelegationActor, actor string) (domain.GrantDelegation, error) {
	current := w.LockedGrantDelegation()
	checker, err := w.TransactionRelationChecker(nil)
	if err != nil {
		return domain.GrantDelegation{}, err
	}
	if err = requireAccountGrantAuthorityWithOwner(ctx, checker, current.AccountID, func(ctx context.Context) (domain.UserID, error) {
		return accountOwnerFromReader(ctx, w, current.AccountID)
	}); err != nil {
		return domain.GrantDelegation{}, err
	}
	at := w.AuthorityFence().DecisionAt()
	d, err := w.AccessBindingsW().GrantDelegationsW().MarkRevoked(ctx, id, by, at)
	if err != nil {
		return domain.GrantDelegation{}, err
	}
	count, err := w.WithdrawGrantDelegation(ctx, d, actor, at)
	if err != nil {
		return domain.GrantDelegation{}, err
	}
	if err = emitDelegationRevoked(ctx, w, d, actor, count); err != nil {
		return domain.GrantDelegation{}, err
	}
	return d, shared.RecordOperationEffect(ctx, w)
}
