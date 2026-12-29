// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type sharedInviteOwner struct {
	account, user string
}

type sharedInviteSnapshotKey struct{}
type sharedInviteQueryKey struct{}

type sharedInviteSnapshot struct {
	ready    chan<- struct{}
	release  <-chan struct{}
	open     bool
	closed   bool
	observed bool
}

type sharedInviteSnapshotTracer struct{}

func (sharedInviteSnapshotTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	snapshot, _ := ctx.Value(sharedInviteSnapshotKey{}).(*sharedInviteSnapshot)
	if snapshot == nil || snapshot.observed {
		return ctx
	}
	sql := strings.ToLower(strings.TrimSpace(query.SQL))
	// Successful discovery closes RR and reaches the writer. Error
	// cleanup can also roll back RR, but never starts this RC transaction.
	if snapshot.closed && sql == "begin isolation level read committed" {
		snapshot.observed = true
		snapshot.ready <- struct{}{}
		select {
		case <-snapshot.release:
		case <-ctx.Done():
		}
		return ctx
	}
	return context.WithValue(ctx, sharedInviteQueryKey{}, sql)
}

func (sharedInviteSnapshotTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	snapshot, _ := ctx.Value(sharedInviteSnapshotKey{}).(*sharedInviteSnapshot)
	if snapshot == nil || snapshot.observed || query.Err != nil {
		return
	}
	sql, _ := ctx.Value(sharedInviteQueryKey{}).(string)
	switch {
	case strings.HasPrefix(sql, "begin isolation level repeatable read"):
		snapshot.open = true
		snapshot.closed = false
	case sql == "rollback" && snapshot.open:
		snapshot.closed = true
		snapshot.open = false
	}
}

// This is the membership preparation for P12 on the current schema. The
// measured project grant and HTTP are outside this repository integration test.
func TestOrdinaryInviteSharedActiveRecipients(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"Gen1", "FULL"} {
		t.Run(mode, func(t *testing.T) {
			r := writerProtocolRig(t)
			owners := []sharedInviteOwner{{account: r.a, user: bindingPublicOwner(t, r)}, {account: r.b, user: string(policyActor(t, r, r.b).ID)}}
			for i := range 2 {
				user, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("mjoin-own%d", i))
				owners = append(owners, sharedInviteOwner{account: account, user: user})
			}
			var recipients []sharedInviteOwner
			for i := range 2 {
				user, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("mjoin-rcp%d", i))
				recipients = append(recipients, sharedInviteOwner{account: account, user: user})
			}
			w, err := lifecycleOwner(r).Writer(r.ctx)
			require.True(t, err == nil, "open owner fixture writer")
			defer policyFixtureRollback(w)
			var tuples []service.RelationTuple
			for _, p := range append(append([]sharedInviteOwner(nil), owners...), recipients...) {
				tuples = append(tuples,
					service.RelationTuple{User: "user:" + p.user, Relation: "owner", Object: "account:" + p.account},
					service.RelationTuple{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + p.account},
				)
			}
			require.True(t, w.EmitFGARelationWrite(r.ctx, tuples) == nil, "seed account ownership and ancestry")
			require.True(t, w.Commit(r.ctx) == nil, "commit owner fixtures")

			cfg := r.runtime.Config()
			cfg.ConnConfig.Tracer = sharedInviteSnapshotTracer{}
			r.runtime, err = pgxpool.NewWithConfig(r.ctx, cfg)
			require.True(t, err == nil, "open traced runtime pool")
			t.Cleanup(r.runtime.Close)
			r.repo = kanamepg.New(r.runtime, nil)
			if mode == "FULL" {
				full, contract := fullContractActivate(t, r)
				r.repo, r.ctx = full, contract.Context(r.ctx)
			} else {
				require.True(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle) == nil, "activate Gen1 writer")
			}

			runners := make(map[domain.AccountID]*kanamepg.InviteDecisions)
			for _, owner := range owners {
				runner, err := kanamepg.NewInviteDecisionRunner(r.ctx, r.repo, r.bundle)
				require.True(t, err == nil, "configure invite decisions")
				runners[domain.AccountID(owner.account)] = runner
			}
			ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
			require.True(t, err == nil, "configure durable operations")
			for i, recipient := range recipients {
				t.Run(fmt.Sprintf("recipient-%d", i+1), func(t *testing.T) {
					runSharedActiveInviteWave(t, r, runners, ops, owners[:3], owners[3], recipient)
				})
			}
		})
	}
}

func runSharedActiveInviteWave(t *testing.T, r protocolRig, runners map[domain.AccountID]*kanamepg.InviteDecisions, ops operations.Repo, owners []sharedInviteOwner, overflow, recipient sharedInviteOwner) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 20*time.Second)
	defer func() {
		cancel()
		drain, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if operations.Wait(drain) != nil {
			t.Error("invite dispatcher did not drain after cancellation")
		}
	}()

	var email domain.Email
	err := r.admin.QueryRow(ctx, `SELECT email FROM ONLY kaname.users
		WHERE id=$1 AND account_id=$2 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL`,
		recipient.user, recipient.account).Scan(&email)
	require.True(t, err == nil, "fixture recipient must already be active and verified")

	reconcileIDs := func() []int64 {
		t.Helper()
		var ids []int64
		err := r.admin.QueryRow(ctx, `SELECT ARRAY(SELECT id FROM ONLY kaname.resource_reconcile_outbox
		    WHERE object_type='iam.user' AND object_id=$1 AND event_type='mirror.upsert' ORDER BY id)`,
			recipient.user).Scan(&ids)
		require.True(t, err == nil, "read recipient reconciliation events")
		return ids
	}
	before := reconcileIDs()
	ready := make(chan struct{}, len(owners))
	release := make(chan struct{})
	uc := userapp.NewInviteUserUseCase(r.repo, ops, delegationNativeDoor{r: r}).
		WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil).
		WithInviteDecisions(inviteObservedRunner{
			base: runners[domain.AccountID(owners[0].account)],
			run: func(worker context.Context, in userapp.InviteDecisionIntent, body func(context.Context, userapp.InviteMutationWriter, userapp.PreparedInvite) error) error {
				// The dispatcher detaches the caller; propagate the test's
				// cancellation without replacing the real execution context.
				worker, stop := context.WithCancel(worker)
				defer stop()
				stopCancellation := context.AfterFunc(ctx, stop)
				defer stopCancellation()
				snapshot := &sharedInviteSnapshot{ready: ready, release: release}
				return runners[in.AccountID].RunInviteDecision(context.WithValue(worker, sharedInviteSnapshotKey{}, snapshot), in, body)
			},
		})

	type admission struct {
		op    *operations.Operation
		err   error
		token string
	}
	admissions := make([]admission, len(owners))
	start := make(chan struct{})
	admitCtx, cancelAdmit := context.WithTimeout(ctx, 8*time.Second)
	defer cancelAdmit()
	var callers sync.WaitGroup
	for i, owner := range owners {
		callers.Go(func() {
			<-start
			caller, stop := context.WithCancel(declarerCtx(admitCtx, owner.user))
			defer stop()
			admissions[i].op, admissions[i].err = uc.CreateMembership(caller, membershipapp.CreateInput{
				AccountID: domain.AccountID(owner.account), Email: email,
			})
		})
	}
	close(start)
	callers.Wait()

	admitted := 0
	for i, a := range admissions {
		if a.err != nil || a.op == nil {
			t.Errorf("owner %d: membership admission failed (code %s)", i+1, status.Code(a.err))
			continue
		}
		admitted++
		require.True(t, !a.op.Done && strings.HasPrefix(a.op.ID, domain.PrefixOperationIAM), "expected an admitted IAM operation")
	}
	snapshotCtx, cancelSnapshot := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSnapshot()
	var snapshots int
	for snapshots < admitted {
		select {
		case <-ready:
			snapshots++
		case <-snapshotCtx.Done():
			t.Fatalf("only %d of %d admitted invitations reached first discovery", snapshots, admitted)
		}
	}
	for i := range admissions {
		a := &admissions[i]
		if a.op == nil {
			continue
		}
		err := r.admin.QueryRow(snapshotCtx, `SELECT execution_token::text FROM ONLY kaname.operations
			WHERE id=$1 AND NOT done AND execution_effect IS NULL AND principal_type='user' AND principal_id=$2`,
			a.op.ID, owners[i].user).Scan(&a.token)
		if err != nil || a.token == "" {
			t.Errorf("owner %d: original operation claim was not visible before application", i+1)
		}
	}
	close(release)
	require.True(t, operations.Wait(ctx) == nil, "admitted invite workers must drain within the wave budget")

	checkAdmissions := func() {
		t.Helper()
		for i, a := range admissions {
			if a.op != nil {
				checkSharedActiveInvite(t, ctx, r, ops, i+1, owners[i], recipient, email, a.op, a.token)
			}
		}
	}
	checkAdmissions()
	if t.Failed() {
		return
	}
	joined := reconcileIDs()
	require.True(t, len(joined) == len(before)+len(owners) && slices.Equal(before, joined[:len(before)]),
		"each new membership must enqueue one reconciliation event")
	// The recipient's home account and the three admitted memberships
	// exhaust the four immediate parents. Check the refusal and re-read
	// every original receipt and durable effect after that decision.
	checkSharedActiveInviteLimit(t, ctx, r, ops, runners[domain.AccountID(overflow.account)], overflow, recipient, email)
	checkAdmissions()
	require.True(t, slices.Equal(joined, reconcileIDs()), "refusal must preserve exactly the existing events")
}

func checkSharedActiveInvite(t *testing.T, ctx context.Context, r protocolRig, ops operations.Repo, position int, owner, recipient sharedInviteOwner, email domain.Email, initial *operations.Operation, token string) {
	t.Helper()
	done, err := ops.Get(declarerCtx(ctx, owner.user), initial.ID)
	if err != nil || done == nil || !done.Done || done.ID != initial.ID {
		t.Errorf("owner %d: terminal receipt for the original operation was not readable (code %s)", position, status.Code(err))
		return
	}
	if done.Error != nil {
		t.Errorf("owner %d: operation failed (code %d, exact terminal serialization conflict %t)", position, done.Error.GetCode(),
			done.Error.GetCode() == int32(codes.Aborted) && done.Error.GetMessage() == iamerr.SerializationConflictTerminalText)
		return
	}
	var metadata iamv1.CreateMembershipMetadata
	var receipt iamv1.Membership
	if done.Metadata == nil || !proto.Equal(initial.Metadata, done.Metadata) || done.Metadata.UnmarshalTo(&metadata) != nil ||
		metadata.GetAccountId() != owner.account || metadata.GetUserId() != recipient.user ||
		done.Response == nil || done.Response.UnmarshalTo(&receipt) != nil || receipt.GetId() == "" ||
		receipt.GetAccountId() != owner.account || receipt.GetUserId() != recipient.user ||
		receipt.GetInvitedBy() != owner.user || receipt.GetState() != iamv1.Membership_ACTIVE {
		t.Errorf("owner %d: typed metadata or ACTIVE membership receipt did not match the admitted grant", position)
		return
	}
	var originalEffect, uniquePerson, exactMembership, noMail bool
	err = r.admin.QueryRow(ctx, `SELECT
		EXISTS(SELECT FROM ONLY kaname.operations
			WHERE id=$1 AND done AND execution_token::text=$2 AND execution_effect='applied'
			  AND principal_type='user' AND principal_id=$3),
		(SELECT count(*)=1 AND bool_and(id=$4 AND account_id=$5 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL)
			FROM ONLY kaname.users WHERE lower(email)=lower($6)),
		(SELECT count(*)=1 AND bool_and(m.id=$8 AND m.invited_by=$3 AND m.state='ACTIVE'
			AND (SELECT count(*)=1 FROM ONLY kaname.resource_reconcile_outbox e
				WHERE e.object_type='iam.user' AND e.object_id=$4 AND e.event_type='mirror.upsert' AND e.xmin=m.xmin))
			FROM ONLY kaname.memberships m WHERE m.user_id=$4 AND m.account_id=$7),
		NOT EXISTS(SELECT FROM kaname.invite_mail_outbox WHERE event_type='mail.invite.send'
			AND (payload->>'user_id'=$4 OR lower(payload->>'to')=lower($6)))`,
		initial.ID, token, owner.user, recipient.user, recipient.account, string(email), owner.account, receipt.GetId()).
		Scan(&originalEffect, &uniquePerson, &exactMembership, &noMail)
	if err != nil || !originalEffect || !uniquePerson || !exactMembership || !noMail {
		t.Errorf("owner %d: durable state mismatch (query completed %t, original claim applied %t, unique active user %t, exact active membership %t, no invite mail %t)",
			position, err == nil, originalEffect, uniquePerson, exactMembership, noMail)
	}
}

func checkSharedActiveInviteLimit(t *testing.T, ctx context.Context, r protocolRig, ops operations.Repo, runner *kanamepg.InviteDecisions, overflow, recipient sharedInviteOwner, email domain.Email) {
	t.Helper()
	limit := make(chan bool, 1)
	uc := userapp.NewInviteUserUseCase(r.repo, ops, delegationNativeDoor{r: r}).
		WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil).
		WithInviteDecisions(inviteObservedRunner{base: runner, run: func(worker context.Context, in userapp.InviteDecisionIntent, body func(context.Context, userapp.InviteMutationWriter, userapp.PreparedInvite) error) error {
			worker, stop := context.WithCancel(worker)
			defer stop()
			stopCancellation := context.AfterFunc(ctx, stop)
			defer stopCancellation()
			err := runner.RunInviteDecision(worker, in, body)
			select {
			case limit <- errors.Is(err, kaname.ErrSourceReadLimit):
			case <-worker.Done():
			}
			return err
		}})
	caller := declarerCtx(ctx, overflow.user)
	op, err := uc.CreateMembership(caller, membershipapp.CreateInput{AccountID: domain.AccountID(overflow.account), Email: email})
	require.True(t, err == nil && op != nil && !op.Done, "expected an admitted fourth invitation")
	require.True(t, operations.Wait(ctx) == nil, "fourth invitation did not finish")
	select {
	case atLimit := <-limit:
		require.True(t, atLimit, "fourth invitation must encounter the parent limit")
	default:
		t.Fatal("fourth invitation did not reach the decision")
	}
	done, err := ops.Get(caller, op.ID)
	require.True(t, err == nil && done != nil && done.Done && done.ID == op.ID && done.Error != nil && done.Response == nil, "expected a terminal refusal")
	var confirmed bool
	err = r.admin.QueryRow(ctx, `SELECT
		(SELECT count(*)=4 AND bool_and(state='ACTIVE') AND bool_or(account_id=$2) AND NOT bool_or(account_id=$3)
			FROM ONLY kaname.memberships WHERE user_id=$1)
		AND EXISTS(SELECT FROM ONLY kaname.operations WHERE id=$4 AND done AND execution_effect IS DISTINCT FROM 'applied')`,
		recipient.user, recipient.account, overflow.account, op.ID).Scan(&confirmed)
	require.True(t, err == nil && confirmed, "refusal must preserve four memberships and apply no effect")
}
