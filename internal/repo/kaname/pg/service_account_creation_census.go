// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type serviceAccountCreationCensus struct {
	account domain.Account
	target  domain.ServiceAccount
	actor   domain.Subject
	held    *initialRegistrationCapture
}

func captureServiceAccountCreationCensus(ctx context.Context, parents *resourceParentCapture, target domain.ServiceAccount, actor domain.Subject) (*serviceAccountCreationCensus, error) {
	if !nativeQuestionToken(string(target.ID)) || !nativeQuestionToken(string(target.AccountID)) ||
		target.Validate() != nil || target.CreatedBy != actor ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) ||
		!nativeQuestionToken(string(actor.ID)) || actor.Validate() != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	id := string(target.ID)
	for _, predicate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{"iam.serviceAccount", []resourceSourceKind{resourceSourceIAMObject, resourceSourceMirror,
			resourceSourceObjectMembers, resourceSourceObjectLedger, resourceSourceServiceAccountIdentityResidue}},
		{"iam_service_account", []resourceSourceKind{resourceSourceParentEdges, resourceSourceDescendantEdges,
			resourceSourceRegistrationScopes, resourceSourceProjectBinding, resourceSourceRegistrationPointers,
			resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceObjectReceipts,
			resourceSourceObjectPublication, resourceSourceObjectRetirement}},
	} {
		for _, kind := range predicate.kinds {
			rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: kind, typ: predicate.typ, id: id})
			if err != nil {
				return nil, err
			}
			if len(rows) != 0 {
				return nil, kaname.ErrSourceUnconfirmed
			}
		}
	}
	ref := domain.ResourceRef{Type: "iam.serviceAccount", ID: id}
	account, held, err := captureNativeInitialAccountSources(ctx, parents, ref, target.AccountID, actor)
	if err != nil {
		return nil, err
	}
	target.Labels, target.AccessLabels = maps.Clone(target.Labels), maps.Clone(target.AccessLabels)
	return &serviceAccountCreationCensus{account: account, target: target, actor: actor, held: held}, ctx.Err()
}
