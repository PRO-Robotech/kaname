// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// captureNativeInitialAccountSources uses the same canonical native account
// hierarchy and carrier census for both newly created resource types.
func captureNativeInitialAccountSources(ctx context.Context, parents *resourceParentCapture, ref domain.ResourceRef,
	accountID domain.AccountID, actor domain.Subject,
) (domain.Account, *initialRegistrationCapture, error) {
	account := domain.ScopeAnchor{Type: "account", ID: string(accountID)}
	accountRows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.account", id: account.ID})
	if err != nil {
		return domain.Account{}, nil, err
	}
	if len(accountRows) == 0 {
		return domain.Account{}, nil, iamerr.Wrapf(iamerr.ErrReferenceMissing, "Account %s not found", account.ID)
	}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	scopes := []domain.ScopeAnchor{account, cluster}
	seen := &initialRegistrationCapture{actor: actor}
	for _, scope := range scopes {
		rows, err := captureInitialRegistrationAncestorSources(ctx, parents, scope)
		if err != nil {
			return domain.Account{}, nil, err
		}
		seen.ancestors = append(seen.ancestors, rows)
	}
	if err := parents.captureInitialAccountClusterPath(ctx, seen.ancestors[0], cluster); err != nil {
		return domain.Account{}, nil, err
	}
	owner, err := captureInitialRegistrationAccountOwner(ctx, parents, seen.ancestors[0])
	if err != nil {
		return domain.Account{}, nil, err
	}
	seen.accountOwner = owner
	// Require both JSON objects to exist even when empty. An omitted protected
	// map cannot attest to the absence of matching parent selectors.
	images, err := resourceDecodeRows[struct {
		ID           domain.AccountID `json:"id"`
		Labels       domain.Labels    `json:"labels"`
		AccessLabels domain.Labels    `json:"access_labels"`
	}](accountRows)
	if err != nil || len(images) != 1 {
		return domain.Account{}, nil, kaname.ErrSourceUnconfirmed
	}
	image := domain.Account{ID: images[0].ID, OwnerUserID: domain.UserID(owner.Recipient.ID), Labels: images[0].Labels, AccessLabels: images[0].AccessLabels}
	seen.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, seen.ancestors)
	if err != nil {
		return domain.Account{}, nil, err
	}
	if err := captureInitialObjectRelationBindings(ctx, parents, seen, scopes); err != nil {
		return domain.Account{}, nil, err
	}
	seen.initialRegistrationBindingCensus, err = captureInitialObjectRoleBindings(ctx, parents, ref, scopes)
	if err != nil {
		return domain.Account{}, nil, err
	}
	if err := seen.captureRoleProjectionChildren(ctx); err != nil {
		return domain.Account{}, nil, err
	}
	return image, seen, ctx.Err()
}
