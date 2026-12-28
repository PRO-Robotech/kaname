// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// This test deliberately passes when it observes the six old failures from
// active-active-operation-recovery.md. Use the final schema at 737eaae so an
// installation of the new protocol cannot change the legacy experiment.
func TestOperationLegacyRecoveryOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL 16")
	}
	const legacyVersion = 20261228044256
	r, owner := writerProtocolRigBeforePreparation(t, migrationStage{source: migrations.FS, version: legacyVersion})
	var version int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)

	ops := operations.NewRepo(r.runtime, "kaname")
	readback := operations.NewRepo(r.admin, "kaname")
	log := slog.New(slog.DiscardHandler)
	resolver := operationresolver.New(r.repo, nil, nil, operationresolver.WithLogger(log))
	config := operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Minute}
	reconciler := operations.NewReconciler(r.runtime, resolver, config, operations.WithReconcilerLogger(log))
	var clock time.Time
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&clock))
	var firstOwner, laterOwner string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.a).Scan(&firstOwner))
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.b).Scan(&laterOwner))
	first := operations.Principal{Type: "user", ID: firstOwner}
	admit := func(t *testing.T, msg proto.Message, modified time.Time) operations.Operation {
		t.Helper()
		op, err := operations.New(domain.PrefixOperationIAM, "interrupted legacy operation", msg)
		require.NoError(t, err)
		op.CreatedAt, op.ModifiedAt, op.Principal = modified, modified, first
		require.NoError(t, ops.Create(r.ctx, op))
		legacyRecoveryPending(t, r.ctx, readback, op)
		return op
	}
	abandoned := func(t *testing.T, msg proto.Message) operations.Operation {
		t.Helper()
		return admit(t, msg, clock.Add(-time.Hour))
	}
	userTarget := func(t *testing.T, suffix string) *iamv1.BlockUserMetadata {
		t.Helper()
		return &iamv1.BlockUserMetadata{UserId: seedMemberUser(t, r.ctx, r.admin, r.a, suffix), AccountId: r.a}
	}
	readUserState := func(t *testing.T, id string) string {
		t.Helper()
		var status string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT invite_status FROM kaname.users WHERE id=$1`, id).Scan(&status))
		return status
	}
	userBlockEvidence := func(t *testing.T, id string) (audits, cutoffs int) {
		t.Helper()
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.user.blocked' AND event_payload->>'resource_id'=$1),
			(SELECT count(*) FROM kaname.user_token_revocations WHERE user_id=$1)`, id).Scan(&audits, &cutoffs))
		return audits, cutoffs
	}
	recoverOne := func(t *testing.T, op operations.Operation, response proto.Message) {
		t.Helper()
		n, err := reconciler.Sweep(r.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		legacyRecoverySuccess(t, r.ctx, readback, op, response)
	}

	t.Run("block-reports-success-for-active-user", func(t *testing.T) {
		m := userTarget(t, "legacy-block")
		op := abandoned(t, m)
		require.Equal(t, "ACTIVE", readUserState(t, m.UserId))
		var reply iamv1.User
		recoverOne(t, op, &reply)
		require.True(t, reply.GetId() == m.UserId)
		require.Equal(t, iamv1.User_ACTIVE, reply.GetInviteStatus())
		require.Equal(t, "ACTIVE", readUserState(t, m.UserId))
		audits, cutoffs := userBlockEvidence(t, m.UserId)
		require.Zero(t, audits)
		require.Zero(t, cutoffs)
	})

	t.Run("disable-reports-success-for-enabled-service-account", func(t *testing.T) {
		sa := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "legacy-recovery-sa")
		op := abandoned(t, &iamv1.DisableServiceAccountMetadata{ServiceAccountId: string(sa.ID), AccountId: r.a})
		require.True(t, sa.Enabled)
		var reply iamv1.ServiceAccount
		recoverOne(t, op, &reply)
		require.True(t, reply.GetId() == string(sa.ID))
		require.True(t, reply.GetEnabled())
		var enabled bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT enabled FROM kaname.service_accounts WHERE id=$1`, sa.ID).Scan(&enabled))
		require.True(t, enabled)
	})

	t.Run("revoke-reports-success-for-active-binding", func(t *testing.T) {
		m := userTarget(t, "legacy-grantee")
		id := groupLifecycleBinding(t, r, r.a, m.UserId, "legacy_recovery", domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}})
		op := abandoned(t, &iamv1.RevokeAccessBindingMetadata{AccessBindingId: string(id), AccountId: r.a})
		var reply iamv1.AccessBinding
		recoverOne(t, op, &reply)
		require.True(t, reply.GetId() == string(id))
		require.Equal(t, iamv1.AccessBinding_ACTIVE, reply.GetStatus())
		var active bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT status='ACTIVE' AND revoked_at IS NULL AND revoked_by_user_id IS NULL
			AND EXISTS (SELECT 1 FROM kaname.access_binding_subjects WHERE binding_id=$1 AND subject_id=$2)
			FROM kaname.access_bindings WHERE id=$1`, id, m.UserId).Scan(&active))
		require.True(t, active)
	})

	t.Run("older-command-adopts-later-commands-result", func(t *testing.T) {
		m := userTarget(t, "legacy-later")
		old := abandoned(t, m)
		require.Equal(t, "ACTIVE", readUserState(t, m.UserId))
		audits, cutoffs := userBlockEvidence(t, m.UserId)
		require.Zero(t, audits)
		require.Zero(t, cutoffs)

		// The independent request runs the legacy Block worker to completion.
		caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: laterOwner})
		later, err := userapp.NewBlockUserUseCase(owner, ops).Execute(caller, domain.UserID(m.UserId))
		require.NoError(t, err)
		require.True(t, later.ID != old.ID)
		awaitOperation(t, r.ctx, readback, later.ID)
		var laterReply iamv1.User
		legacyRecoverySuccess(t, r.ctx, readback, *later, &laterReply)
		require.True(t, laterReply.GetId() == m.UserId)
		require.Equal(t, iamv1.User_BLOCKED, laterReply.GetInviteStatus())
		legacyRecoveryPending(t, r.ctx, readback, old)
		require.Equal(t, "BLOCKED", readUserState(t, m.UserId))

		var oldReply iamv1.User
		recoverOne(t, old, &oldReply)
		require.True(t, proto.Equal(&laterReply, &oldReply), "old operation copied the later command's response")
		require.Equal(t, "BLOCKED", readUserState(t, m.UserId))
		audits, cutoffs = userBlockEvidence(t, m.UserId)
		require.Equal(t, 1, audits)
		require.Equal(t, 1, cutoffs)
		var laterActor bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT event_payload->>'actor'=$2 FROM kaname.audit_outbox
			WHERE event_type='iam.user.blocked' AND event_payload->>'resource_id'=$1`, m.UserId, laterOwner).Scan(&laterActor))
		require.True(t, laterActor)
	})

	t.Run("single-connection-is-held-while-resolver-acquires", func(t *testing.T) {
		m := userTarget(t, "legacy-one-conn")
		op := abandoned(t, m)
		trace := &legacyRecoveryAcquireTrace{nested: make(chan context.CancelFunc, 1)}
		cfg := r.runtime.Config()
		cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
		cfg.ConnConfig.Tracer = trace
		single, err := pgxpool.NewWithConfig(r.ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(single.Close)
		blocked := operations.NewReconciler(single, operationresolver.New(pg.New(single, nil), nil, nil),
			operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Minute, ResolveTimeout: time.Minute}, operations.WithReconcilerLogger(log))
		ctx, stop := context.WithCancel(r.ctx)
		defer stop()
		type result struct {
			n   int
			err error
		}
		finished := make(chan result, 1)
		go func() {
			n, err := blocked.Sweep(ctx)
			finished <- result{n, err}
		}()

		select {
		case cancelRead := <-trace.nested:
			defer cancelRead()
			stats := single.Stat()
			require.EqualValues(t, 1, stats.MaxConns())
			require.EqualValues(t, 1, stats.AcquiredConns())
			require.Zero(t, stats.IdleConns())
			legacyRecoveryPending(t, r.ctx, readback, op)
			var claimed string
			require.ErrorIs(t, r.admin.QueryRow(r.ctx, `SELECT id FROM kaname.operations WHERE id=$1 FOR UPDATE SKIP LOCKED`, op.ID).Scan(&claimed), pgx.ErrNoRows,
				"the old sweep holds the row while the resolver asks for a second connection")
			cancelRead()
		case <-finished:
			t.Fatal("sweep finished before its nested pool acquisition")
		case <-r.ctx.Done():
			t.Fatal("nested acquisition never started")
		}
		select {
		case got := <-finished:
			require.NoError(t, got.err)
			require.Zero(t, got.n)
		case <-r.ctx.Done():
			t.Fatal("sweep did not return after nested acquisition was canceled")
		}
		require.EqualValues(t, 1, single.Stat().CanceledAcquireCount())
		require.Zero(t, single.Stat().AcquiredConns())
		legacyRecoveryPending(t, r.ctx, readback, op)
		require.NoError(t, single.Ping(r.ctx))

		// Same claim pool and row, with the read on an independent pool.
		control := operations.NewReconciler(single, resolver, config, operations.WithReconcilerLogger(log))
		n, err := control.Sweep(r.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		var reply iamv1.User
		legacyRecoverySuccess(t, r.ctx, readback, op, &reply)
		require.True(t, reply.GetId() == m.UserId)
		require.Equal(t, "ACTIVE", readUserState(t, m.UserId))
	})

	t.Run("oldest-skips-starve-resolvable-operation", func(t *testing.T) {
		m := userTarget(t, "legacy-starve")
		const skipCount = 101
		skips := make([]operations.Operation, skipCount)
		for i := range skips {
			skips[i] = admit(t, nil, clock.Add(-2*time.Hour+time.Duration(i)*time.Second))
		}
		target := abandoned(t, m)
		var attempts []string
		watch := legacyRecoveryResolverFunc(func(ctx context.Context, op operations.Operation) (operations.ResolverResult, error) {
			attempts = append(attempts, op.ID)
			return resolver.Resolve(ctx, op)
		})
		sweep := operations.NewReconciler(r.runtime, watch, config, operations.WithReconcilerLogger(log))
		for range 2 {
			attempts = nil
			require.NoError(t, sweep.RecoverAll(r.ctx))
			require.Len(t, attempts, 100)
			for i, id := range attempts {
				require.True(t, id == skips[i].ID, "old sweep must restart at the oldest Skip")
			}
			legacyRecoveryPending(t, r.ctx, readback, target)
		}

		// A second connection can hold the older rows without altering their
		// state. Claiming the resulting eligible row proves it was resolvable.
		ids := make([]string, len(skips))
		for i, op := range skips {
			ids[i] = op.ID
		}
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
		locked, err := tx.Exec(r.ctx, `SELECT id FROM kaname.operations WHERE id=ANY($1::text[]) FOR UPDATE`, ids)
		require.NoError(t, err)
		require.EqualValues(t, skipCount, locked.RowsAffected())
		attempts = nil
		n, err := sweep.Sweep(r.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Len(t, attempts, 1)
		require.True(t, attempts[0] == target.ID)
		require.NoError(t, tx.Rollback(r.ctx))
		var reply iamv1.User
		legacyRecoverySuccess(t, r.ctx, readback, target, &reply)
		require.True(t, reply.GetId() == m.UserId)
		for _, op := range skips {
			legacyRecoveryPending(t, r.ctx, readback, op)
		}
	})
}

func legacyRecoveryPending(t *testing.T, ctx context.Context, repo operations.Repo, want operations.Operation) {
	t.Helper()
	got, err := repo.Get(ctx, want.ID)
	require.NoError(t, err)
	require.False(t, got.Done)
	require.True(t, got.Error == nil && got.Response == nil, "pending operation has a terminal result")
	require.True(t, proto.Equal(want.Metadata, got.Metadata))
	require.True(t, got.ModifiedAt.Equal(want.ModifiedAt.Truncate(time.Microsecond)), "pending row was rewritten")
}

func legacyRecoverySuccess(t *testing.T, ctx context.Context, repo operations.Repo, want operations.Operation, reply proto.Message) {
	t.Helper()
	got, err := repo.Get(ctx, want.ID)
	require.NoError(t, err)
	require.True(t, got.Done && got.Error == nil && got.Response != nil, "expected a durable terminal success with a response")
	require.True(t, proto.Equal(want.Metadata, got.Metadata))
	require.True(t, want.Principal == got.Principal)
	require.NoError(t, got.Response.UnmarshalTo(reply))
}

type legacyRecoveryResolverFunc func(context.Context, operations.Operation) (operations.ResolverResult, error)

func (f legacyRecoveryResolverFunc) Resolve(ctx context.Context, op operations.Operation) (operations.ResolverResult, error) {
	return f(ctx, op)
}

type legacyRecoveryAcquireTrace struct {
	nested chan context.CancelFunc
}

func (*legacyRecoveryAcquireTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (*legacyRecoveryAcquireTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (trace *legacyRecoveryAcquireTrace) TraceAcquireStart(ctx context.Context, pool *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	if pool.Stat().AcquiredConns() == 1 {
		readCtx, cancel := context.WithCancel(ctx)
		trace.nested <- cancel
		return readCtx
	}
	return ctx
}

func (*legacyRecoveryAcquireTrace) TraceAcquireEnd(context.Context, *pgxpool.Pool, pgxpool.TraceAcquireEndData) {
}
