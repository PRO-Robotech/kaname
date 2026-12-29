// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestOrdinaryInviteRetriesWithReservedFullPolicyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	var sourceActor, sourceMember string
	var sourceGroup domain.GroupID
	f, _, email, _ := inviteFullContractFixture(t, false, false, func(f inviteDecisionFixture) {
		r := f.r
		sourceActor = string(policyActor(t, r, r.b).ID)
		sourceMember = seedMemberUser(t, r.ctx, r.admin, r.b, "invite-retry-source-member")
		allowBindingCreateTestActors(t, r, sourceActor, sourceMember)
		sourceGroup = seedGroup(t, r.ctx, lifecycleOwner(r), domain.AccountID(r.b), "invite-retry-source-group").ID
	})
	r := f.r
	ctx := r.ctx
	membershipCounts(t, r, string(sourceGroup), "user:"+sourceMember, 0)
	sourceWriters, err := kanamepg.NewGrantPolicyWriters(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	add := groupapp.NewAddMemberUseCase(r.repo, f.ops).
		WithGroupAdditionAuthorityWriter(sourceWriters).
		WithGroupAdditionAuthorityAdmission(sourceWriters)

	admitted := make(chan string, 1)
	type sourceCommit struct {
		token string
		at    time.Time
	}
	committed := make(chan sourceCommit, 1)
	observedRepo, trace := observePolicyCensusRetryWithSource(t, r, func(worker context.Context) error {
		// The tracer calls this after the first real RR has closed. Wait until
		// the caller has the receipt before allowing the other writer to commit.
		step, cancel := context.WithTimeout(worker, 10*time.Second)
		defer cancel()
		var operationID string
		select {
		case operationID = <-admitted:
		case <-step.Done():
			return step.Err()
		}
		var witness sourceCommit
		if err := r.admin.QueryRow(step, `SELECT execution_token::text FROM ONLY kaname.operations
			WHERE id=$1 AND NOT done AND execution_effect IS NULL`, operationID).Scan(&witness.token); err != nil {
			return fmt.Errorf("original invite is not executing without an effect: %w", err)
		}
		const census = `SELECT generation::text,row_count::text,revision_sum::text FROM kaname.authority_policy_population_read(4096)`
		var before, after [3]string
		if err := r.runtime.QueryRow(step, census).Scan(&before[0], &before[1], &before[2]); err != nil {
			return fmt.Errorf("read original policy population: %w", err)
		}
		sourceCtx := declarerCtx(r.ctx, sourceActor)
		sourceCtx, cancelSource := context.WithDeadline(sourceCtx, time.Now().Add(10*time.Second))
		defer cancelSource()
		op, err := add.Execute(sourceCtx, groupapp.AddMemberInput{
			GroupID: sourceGroup, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(sourceMember),
		})
		if err != nil {
			return fmt.Errorf("admit concurrent group addition: %w", err)
		}
		if err := awaitOperationOutcome(step, f.ops, op.ID); err != nil {
			return fmt.Errorf("commit concurrent group addition: %w", err)
		}
		if err := r.runtime.QueryRow(step, census).Scan(&after[0], &after[1], &after[2]); err != nil {
			return fmt.Errorf("read committed policy population: %w", err)
		}
		if before == after {
			return errors.New("the authorized group addition must change the policy population")
		}
		if err := r.admin.QueryRow(step, `SELECT clock_timestamp()`).Scan(&witness.at); err != nil {
			return err
		}
		committed <- witness
		return nil
	})
	runner, err := kanamepg.NewFullInviteDecisionRunner(ctx, observedRepo, r.bundle, nil)
	require.NoError(t, err)
	var bodies atomic.Int32
	decisionAt := make(chan time.Time, 1)
	f.uc.WithInviteDecisions(inviteObservedRunner{
		base: runner,
		run: func(ctx context.Context, in userapp.InviteDecisionIntent, body func(context.Context, userapp.InviteMutationWriter, userapp.PreparedInvite) error) error {
			return runner.RunInviteDecision(ctx, in, func(ctx context.Context, w userapp.InviteMutationWriter, p userapp.PreparedInvite) error {
				if bodies.Add(1) == 1 {
					decisionAt <- p.DecisionAt()
				}
				return body(ctx, w, p)
			})
		},
	})

	actor := declarerCtx(ctx, f.actor)
	op, err := f.uc.CreateMembership(actor, membershipapp.CreateInput{AccountID: domain.AccountID(r.a), Email: email})
	require.NoError(t, err)
	require.NotNil(t, op)
	require.True(t, strings.HasPrefix(op.ID, domain.PrefixOperationIAM))
	require.False(t, op.Done)
	admitted <- op.ID

	done := awaitDelegatedOperation(t, ctx, f.ops, op.ID)
	require.Equal(t, op.ID, done.ID)
	require.Zero(t, done.Error.GetCode(), "the original invite must complete successfully")
	reservedPID := requireReservedPolicyRecovery(t, trace)
	source := <-committed
	require.EqualValues(t, 1, bodies.Load(), "only the fresh attempt reaches the invite body")
	require.True(t, (<-decisionAt).After(source.at), "the invite decision is taken after the competing commit")

	var metadata iamv1.CreateMembershipMetadata
	require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
	var receipt iamv1.Membership
	require.NoError(t, done.Response.UnmarshalTo(&receipt))
	require.NotEmpty(t, receipt.GetId())
	require.NotEmpty(t, receipt.GetUserId())
	require.Equal(t, metadata.GetUserId(), receipt.GetUserId())
	require.Equal(t, r.a, receipt.GetAccountId())
	require.Equal(t, f.actor, receipt.GetInvitedBy())
	require.Equal(t, iamv1.Membership_PENDING, receipt.GetState())
	execution := readOperationExecution(t, ctx, r.admin, op.ID)
	require.True(t, execution.done)
	require.NotNil(t, execution.token)
	require.Equal(t, source.token, *execution.token, "the retry keeps the original operation claim")
	require.NotNil(t, execution.effect)
	require.Equal(t, "applied", *execution.effect)

	countEffects := func() [7]int {
		t.Helper()
		var counts [7]int
		const query = `SELECT
			(SELECT count(*) FROM kaname.users WHERE lower(email)=lower($1)),
			(SELECT count(*) FROM kaname.users WHERE id=$2 AND lower(email)=lower($1)
			  AND account_id=$3 AND invite_status='PENDING'),
			(SELECT count(*) FROM kaname.memberships WHERE user_id=$2),
			(SELECT count(*) FROM kaname.memberships WHERE user_id=$2 AND account_id=$3
			  AND invited_by=$4 AND state='PENDING' AND id=$5),
			(SELECT count(*) FROM kaname.invite_mail_outbox WHERE event_type='mail.invite.send'
			  AND (payload->>'user_id'=$2 OR lower(payload->>'to')=lower($1))),
			(SELECT count(*) FROM kaname.invite_mail_outbox WHERE event_type='mail.invite.send'
			  AND payload->>'user_id'=$2 AND payload->>'account_id'=$3 AND lower(payload->>'to')=lower($1)),
			(SELECT count(*) FROM ONLY kaname.operations WHERE principal_type='user'
			  AND principal_id=$4 AND metadata_type=$6)`
		require.NoError(t, r.admin.QueryRow(ctx, query, string(email), receipt.GetUserId(), r.a, f.actor, receipt.GetId(), done.Metadata.GetTypeUrl()).
			Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5], &counts[6]))
		return counts
	}
	effects := countEffects()
	require.Equal(t, [7]int{1, 1, 1, 1, 1, 1, 1}, effects, "one receipt, person, membership, and mail intent")

	// Terminal visibility can precede dispatcher cleanup. Read again after
	// the workers have drained and the reserved backend has gone away.
	require.NoError(t, operations.Wait(ctx))
	require.Eventually(t, func() bool {
		var gone bool
		return r.admin.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_stat_activity WHERE pid=$1)`, reservedPID).Scan(&gone) == nil && gone
	}, 5*time.Second, 20*time.Millisecond, "the reserved backend must be discarded")
	membershipCounts(t, r, string(sourceGroup), "user:"+sourceMember, 1)
	require.Equal(t, effects, countEffects(), "dispatcher cleanup must not produce duplicates")
	require.Equal(t, execution, readOperationExecution(t, ctx, r.admin, op.ID))
	again, err := f.ops.Get(ctx, op.ID)
	require.NoError(t, err)
	require.True(t, again.Done && again.Error == nil && proto.Equal(done.Response, again.Response))
	require.EqualValues(t, 1, bodies.Load())
	t.Log("policy population changed between RR and RC, and the original invite completed with one reserved retry and one effect")
}
