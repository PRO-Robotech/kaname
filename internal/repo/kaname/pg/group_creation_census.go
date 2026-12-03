// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// A native Group.Create has no project. Its absence, account ancestry,
// public and pending role projections, and the separate holders of folded
// facts are read on one repeatable-read snapshot. This census cannot issue a writer.
type groupCreationCensus struct {
	group   domain.Group
	account domain.Account
	actor   domain.Subject
	held    *initialRegistrationCapture
	review  *groupCreationGrantReview
}

func stageGroupCreationCensus(ctx context.Context, repo *Repository, conn *pgx.Conn, bundle *granteffect.Bundle, group domain.Group, actor domain.Subject,
	budget *relverdict.AdministrativeReadBudget, gen1 bool) (*groupCreationCensus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if conn == nil || budget == nil || !nativeQuestionToken(string(group.ID)) || group.Validate() != nil ||
		!nativeQuestionToken(string(group.AccountID)) ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) || !nativeQuestionToken(string(actor.ID)) || actor.Validate() != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	life, err := newResourceAttemptLifetime(conn, bundle)
	if err != nil {
		return nil, err
	}
	var result *groupCreationCensus
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(rr pgx.Tx) error {
		source, err := newResourceSourceCapture(rr, budget, life)
		if err != nil {
			return err
		}
		remaining := granteffect.MaxInputBytes
		source.remainingBytes = &remaining
		parents, err := newResourceParentCapture(rr, source)
		if err != nil {
			return err
		}
		result, err = captureGroupCreationCensus(ctx, parents, group, actor)
		if err != nil {
			return err
		}
		if repo != nil {
			result.review, err = result.prepareGrantReview(ctx, repo, gen1)
			if err != nil {
				return err
			}
		}
		return source.seal()
	})
	if err != nil {
		life.close()
		return nil, err
	}
	return result, nil
}

func captureGroupCreationCensus(ctx context.Context, parents *resourceParentCapture, group domain.Group, actor domain.Subject) (*groupCreationCensus, error) {
	id := string(group.ID)
	// An unused group ID must not already have membership or emitted facts
	// under either the object (iam_group) or subject userset (group) spelling.
	for _, predicate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{"iam.group", []resourceSourceKind{resourceSourceIAMObject, resourceSourceMirror, resourceSourceGroupCreationMembers, resourceSourceObjectMembers, resourceSourceObjectLedger}},
		{"iam_group", []resourceSourceKind{resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding,
			resourceSourceRegistrationPointers, resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement}},
		{"group", []resourceSourceKind{resourceSourcePointerFacts, resourceSourceFactLedgerHolders}},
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
	account, seen, err := captureNativeInitialAccountSources(ctx, parents, domain.ResourceRef{Type: "iam.group", ID: id}, group.AccountID, actor)
	if err != nil {
		return nil, err
	}
	if _, err := parents.source.lifetime.bundle.PrepareGroupCreation(group, account, domain.ClusterSingletonID); err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	group.Labels = maps.Clone(group.Labels)
	group.AccessLabels = maps.Clone(group.AccessLabels)
	return &groupCreationCensus{group: group, account: account, actor: actor, held: seen}, ctx.Err()
}

// Re-read the same physical rows and absence predicates on the original
// connection after the caller has obtained its RC authority fence. The final
// decision clock, holder checks and INSERT must still belong to this writer.
func (c *groupCreationCensus) recheckBeforeDecision(ctx context.Context, w *authorityWriteTx) error {
	if c == nil || c.held == nil || c.held.source == nil || !c.held.source.sealed || w == nil ||
		w.fence.mode != kaname.AuthorityFenceGlobal {
		return kaname.ErrSourceUnconfirmed
	}
	source := c.held.source
	if err := source.lifetime.prepare(w); err != nil {
		return err
	}
	return source.recheck(ctx, w)
}
