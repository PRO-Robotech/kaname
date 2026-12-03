// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type bindingReservationQuery struct{}

type bindingReservationObservation struct {
	attempts                int
	discovering             bool
	censusRead              bool
	sourceCommitted         bool
	firstError              *pgconn.PgError
	reservationPID          uint32
	reservationOutsideTx    bool
	reservedSnapshotPID     uint32
	lockHeldInSnapshot      bool
	reservedEntryPID        uint32
	reservedPolicySucceeded bool
	err                     error
}

// The only schedule change is after the first real RR census closes, before
// signed policy entry consumes it. The competing commit uses the public group UC.
type bindingReservationTrace struct {
	mu              sync.Mutex
	observed        bindingReservationObservation
	reservedEntry   string
	commitSource    func(context.Context) error
	reservationHeld func(context.Context, uint32) (bool, error)
}

func (tr *bindingReservationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, bindingReservationQuery{}, strings.TrimSpace(strings.ToLower(q.SQL)))
}

func (tr *bindingReservationTrace) TraceQueryEnd(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(bindingReservationQuery{}).(string)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	o := &tr.observed
	if o.reservedPolicySucceeded || o.err != nil {
		return
	}
	pid := c.PgConn().PID()
	switch {
	case strings.HasPrefix(sql, "begin isolation level repeatable read") && q.Err == nil:
		o.attempts++
		o.discovering = true
		o.censusRead = false
		if o.reservationPID != 0 {
			o.reservedSnapshotPID = pid
			o.lockHeldInSnapshot, o.err = tr.reservationHeld(ctx, pid)
		}
	case strings.Contains(sql, "kaname.authority_policy_population_read(") && q.Err == nil:
		o.censusRead = true
	case (sql == "commit" || sql == "rollback") && q.Err == nil && o.discovering:
		o.discovering = false
		if o.censusRead && !o.sourceCommitted {
			o.err = tr.commitSource(ctx)
			o.sourceCommitted = o.err == nil
		}
	case strings.Contains(sql, "kaname.authority_policy_epoch_lock_full_v2("):
		if o.firstError == nil && errors.As(q.Err, &o.firstError) {
			return
		}
		o.reservedPolicySucceeded = o.reservedEntryPID == pid && q.Err == nil
	case strings.Contains(sql, "pg_catalog.pg_advisory_lock(1262569283,0)") && q.Err == nil:
		o.reservationPID = pid
		o.reservationOutsideTx = c.PgConn().TxStatus() == 'I'
	case o.reservationPID != 0 && strings.Contains(sql, tr.reservedEntry):
		o.err = q.Err
		if q.Err == nil {
			o.reservedEntryPID = pid
		}
	}
}

func observePolicyCensusRetry(t *testing.T, r protocolRig, otherOwner string, otherGroup domain.GroupID, otherMember string) (*kanamepg.Repository, *bindingReservationTrace) {
	t.Helper()
	ctx := r.ctx
	writers, err := kanamepg.NewGrantPolicyWriters(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	add := groupapp.NewAddMemberUseCase(r.repo, ops).
		WithGroupAdditionAuthorityWriter(writers).
		WithGroupAdditionAuthorityAdmission(writers)
	member := groupapp.AddMemberInput{GroupID: otherGroup, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(otherMember)}
	return observePolicyCensusRetryWithSource(t, r, func(ctx context.Context) error {
		op, err := add.Execute(declarerCtx(ctx, otherOwner), member)
		if err != nil {
			return err
		}
		if err = awaitOperationOutcome(ctx, ops, op.ID); err != nil {
			return fmt.Errorf("disjoint group member addition did not commit: %w", err)
		}
		return nil
	})
}

func observePolicyCensusRetryWithSource(t *testing.T, r protocolRig, commitSource func(context.Context) error) (*kanamepg.Repository, *bindingReservationTrace) {
	t.Helper()
	return observePolicyCensusRetryWithEntry(t, r, "kaname.authority_policy_reserved_enter_v1(", commitSource)
}

func observePolicyCensusRetryWithEntry(t *testing.T, r protocolRig, reservedEntry string, commitSource func(context.Context) error) (*kanamepg.Repository, *bindingReservationTrace) {
	t.Helper()
	ctx := r.ctx
	tracer := &bindingReservationTrace{
		reservedEntry: reservedEntry,
		commitSource:  commitSource,
		reservationHeld: func(ctx context.Context, pid uint32) (bool, error) {
			var held bool
			err := r.admin.QueryRow(ctx, `SELECT EXISTS (
				SELECT FROM pg_catalog.pg_locks WHERE pid=$1 AND granted AND locktype='advisory'
				AND mode='ExclusiveLock' AND classid=1262569283::oid AND objid=0 AND objsubid=2
				AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
			)`, pid).Scan(&held)
			return held, err
		},
	}
	cfg := r.runtime.Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	observed := r
	observed.runtime, observed.repo = pool, kanamepg.New(pool, nil)
	observedRepo, _ := fullContractRepository(t, observed)
	return observedRepo, tracer
}

func requireReservedPolicyRecovery(t *testing.T, tracer *bindingReservationTrace) uint32 {
	t.Helper()
	tracer.mu.Lock()
	proof := tracer.observed
	tracer.mu.Unlock()
	require.NoError(t, proof.err)
	require.True(t, proof.sourceCommitted)
	require.NotNil(t, proof.firstError)
	require.Equal(t, "40001", proof.firstError.Code)
	require.Equal(t, "full policy population changed", proof.firstError.Message)
	require.Equal(t, 2, proof.attempts, "request succeeds on the first existing retry")
	require.True(t, proof.reservationOutsideTx)
	require.Positive(t, proof.reservationPID)
	require.Equal(t, proof.reservationPID, proof.reservedSnapshotPID)
	require.True(t, proof.lockHeldInSnapshot)
	require.Equal(t, proof.reservationPID, proof.reservedEntryPID)
	require.True(t, proof.reservedPolicySucceeded)
	return proof.reservationPID
}

func TestBindingCreateAdmissionRetriesWithReservedFullPolicyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	ctx := r.ctx
	owner := bindingPublicOwner(t, r)
	otherOwner := policyActor(t, r, r.b)
	recipient := seedMemberUser(t, ctx, r.admin, r.a, "binding-reservation-recipient")
	otherMember := seedMemberUser(t, ctx, r.admin, r.b, "binding-reservation-source-member")
	allowBindingCreateTestActors(t, r, owner, recipient, string(otherOwner.ID), otherMember)
	template := bindingRow(t, r, stageBinding(t, r, r.a, false))
	target := seedGroup(t, ctx, lifecycleOwner(r), domain.AccountID(r.a), "binding-reservation-target")
	otherGroup := seedGroup(t, ctx, lifecycleOwner(r), domain.AccountID(r.b), "binding-reservation-source")

	r.repo, _ = fullContractActivate(t, r)
	observedRepo, tracer := observePolicyCensusRetry(t, r, string(otherOwner.ID), otherGroup.ID, otherMember)
	ops := operations.NewRepo(r.runtime, "kaname")
	bindingWriters, err := kanamepg.NewGrantPolicyWriters(ctx, observedRepo, r.bundle)
	require.NoError(t, err)
	create := bindingapp.NewCreateAccessBindingUseCase(observedRepo, ops, rolePolicyCatalog(t, r)).WithBindingDecisions(bindingWriters)
	op, err := create.Execute(declarerCtx(ctx, owner), domain.AccessBinding{
		RoleID: template.RoleID, ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
		Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
		Target:   domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.group", ID: string(target.ID)}}},
	})
	require.NoError(t, err)
	requireReservedPolicyRecovery(t, tracer)

	done := awaitOperation(t, ctx, ops, op.ID)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	var response iamv1.AccessBinding
	require.NoError(t, done.Response.UnmarshalTo(&response))
	binding := bindingRow(t, r, domain.AccessBindingID(response.GetId()))
	require.Equal(t, template.RoleID, binding.RoleID)
	require.Equal(t, domain.AccessBindingStatusActive, binding.Status)
	require.Equal(t, []domain.ResourceRef{{Type: "iam.group", ID: string(target.ID)}}, binding.Target.Resources)
	require.Equal(t, []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}}, binding.Subjects)
	var events int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.resource_reconcile_outbox
		WHERE object_type='iam.accessBinding' AND object_id=$1 AND event_type='mirror.upsert'`, binding.ID).Scan(&events))
	require.Equal(t, 1, events)
	membershipCounts(t, r, string(otherGroup.ID), "user:"+otherMember, 1)
}

func TestMembershipCreateRetriesWithReservedFullPolicyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newInviteDecisionFixture(t)
	r := bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(f.r.ctx))
	ctx := r.ctx
	owner := bindingPublicOwner(t, r)
	otherAccount := seedIdentityHomeAccount(t, ctx, r.admin, "membership-reservation-"+ids.NewID("tst"))
	otherOwner := string(policyActor(t, r, otherAccount).ID)
	otherGroup := seedGroup(t, ctx, lifecycleOwner(r), domain.AccountID(otherAccount), "membership-reservation-source")
	otherMember := seedMemberUser(t, ctx, r.admin, otherAccount, "membership-reservation-source-member-"+ids.NewID("tst"))
	recipient := seedMemberUser(t, ctx, r.admin, r.b, "membership-reservation-recipient-"+ids.NewID("tst"))
	allowBindingCreateTestActors(t, r, owner, otherOwner, otherMember, recipient)
	var email domain.Email
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT email FROM kaname.users WHERE id=$1`, recipient).Scan(&email))
	var before int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.memberships WHERE user_id=$1 AND account_id=$2`, recipient, r.a).Scan(&before))
	require.Zero(t, before, "the active user has no prior membership in the invited account")

	r.repo, _ = fullContractActivate(t, r)
	observedRepo, tracer := observePolicyCensusRetry(t, r, otherOwner, otherGroup.ID, otherMember)
	inviteWriters, err := kanamepg.NewFullInviteDecisionRunner(ctx, observedRepo, r.bundle, nil)
	require.NoError(t, err)
	invite := userapp.NewInviteUserUseCase(observedRepo, f.ops, delegationNativeDoor{r: r}).
		WithInviteDecisions(inviteWriters).WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil)
	op, err := invite.CreateMembership(declarerCtx(ctx, owner), membershipapp.CreateInput{
		AccountID: domain.AccountID(r.a), Email: email, DisplayName: "Existing person",
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	done := awaitOperation(t, ctx, f.ops, op.ID)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	requireReservedPolicyRecovery(t, tracer)
	var response iamv1.Membership
	require.NoError(t, done.Response.UnmarshalTo(&response))
	require.Equal(t, recipient, response.GetUserId())
	require.Equal(t, r.a, response.GetAccountId())
	require.Equal(t, owner, response.GetInvitedBy())
	require.Equal(t, iamv1.Membership_ACTIVE, response.GetState())
	var memberships, bindings, mail int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM kaname.memberships WHERE user_id=$1 AND account_id=$2 AND invited_by=$3),
		(SELECT count(*) FROM kaname.access_bindings WHERE subject_type='user' AND subject_id=$1),
		(SELECT count(*) FROM kaname.invite_mail_outbox WHERE payload->>'user_id'=$1)`, recipient, r.a, owner).Scan(&memberships, &bindings, &mail))
	require.Equal(t, 1, memberships)
	require.Zero(t, bindings)
	require.Zero(t, mail)
	membershipCounts(t, r, string(otherGroup.ID), "user:"+otherMember, 1)
}
