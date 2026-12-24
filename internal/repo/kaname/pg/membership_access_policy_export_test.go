// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
)

// The command-only probe uses the real policy writer and native checker.
// The signed admission and execution tests exercise the separate login,
// canonical witness and operation receipt paths.
func MembershipAccessHeldCommandForTest(ctx context.Context, repo *Repository, bundle *granteffect.Bundle,
	actor domain.Subject, change domain.MembershipAccessChange, pair grantsource.MembershipResumePair,
) (err error) {
	writers, err := NewGrantPolicyWriters(ctx, repo, bundle)
	if err != nil {
		return err
	}
	request, err := membershipAccessCommandQuestions(actor, change, membershipAccessWitness{pair: pair})
	if err != nil {
		return err
	}
	opened, err := writers.openPolicyWriter(ctx, request)
	if err != nil {
		return fmt.Errorf("open held membership command policy: %w", err)
	}
	writer := opened.(*semanticAuthorityWriteTx)
	defer func() { err = preparedEntryFailure(err, policyRollback(ctx, writer.tx)) }()
	if err := verifyMembershipAccessPolicyBarriers(ctx, writer.tx, writer.producerBudget); err != nil {
		return err
	}
	planned := &plannedSemanticWriteTx{semanticAuthorityWriteTx: writer, actor: actor, nativeDeclared: true}
	return requireMembershipAccessCommand(ctx, planned, change, writer.fence.decisionAt)
}
