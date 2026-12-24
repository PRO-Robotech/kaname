// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestOperationTarget_PublicServiceAccountOrdinaryWithdrawal(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	w := prepareSAStateFixtureWithCarrier(t, false, false, false, "")
	ctx := w.r.ctx
	logins := twoOperationLogins(t, w.r.admin)
	scene := logins.first.ctx
	scene.UserID = w.actor
	lmTOTP(t, pg.NewLoginMethodRepo(w.r.admin), domain.UserID(w.actor), "synthetic-ordinary-factor", domain.LoginMethodStateActive)
	login := membershipTOTPLogin(t, w.r, logins, scene, w.sa.AccountID, "sao1", 0x4b31, time.Minute, true)
	caller := logins.presented(t, login)
	repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	repo.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return w.r.bundle, nil, nil
	})
	t.Cleanup(func() {
		wait, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		require.NoError(t, operations.Wait(wait))
	})
	h := saapp.NewHandler(nil, nil, nil, nil, nil,
		saapp.NewDisableServiceAccountUseCase(w.r.repo, repo), saapp.NewEnableServiceAccountUseCase(w.r.repo, repo))
	for range 2 {
		op, err := h.Disable(caller, &iamv1.DisableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)})
		require.NoError(t, err)
		requirePublicSAStateResult(t, w, awaitOperation(t, ctx, repo, op.GetId()), false)
	}
	require.Equal(t, 2, countPublicSAStateAudits(t, w, "iam.service_account.disabled"))
	// A public Enable must never use this fallback, even if a caller has
	// the update permission. Only a signed writer can prove restoration.
	before := saStateSnapshot(t, w)
	op, err := h.Enable(caller, &iamv1.EnableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)})
	require.NoError(t, err)
	refused := awaitOperation(t, ctx, repo, op.GetId())
	require.NotNil(t, refused.Error)
	require.Nil(t, refused.Response)
	require.Equal(t, before, saStateSnapshot(t, w))
}

func TestOperationTarget_PublicServiceAccountStateOrdering(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	w := prepareSAStateFixtureWithCarrier(t, false, false, false, "")
	ctx := w.r.ctx
	logins := twoOperationLogins(t, w.r.admin)
	scene := logins.first.ctx
	scene.UserID = w.actor
	lmTOTP(t, pg.NewLoginMethodRepo(w.r.admin), domain.UserID(w.actor), "synthetic-sa-state-factor", domain.LoginMethodStateActive)
	login := membershipTOTPLogin(t, w.r, logins, scene, w.sa.AccountID, "sas1", 0x4b10, time.Minute, true)
	caller := logins.presented(t, login)
	w.activate(t)
	repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	t.Cleanup(func() {
		wait, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		require.NoError(t, operations.Wait(wait))
	})

	start := func(t *testing.T, writer kaname.ServiceAccountStateWriterFactory, enabled bool) string {
		t.Helper()
		disable := saapp.NewDisableServiceAccountUseCase(w.full, repo).WithServiceAccountStateWriter(writer)
		enable := saapp.NewEnableServiceAccountUseCase(w.full, repo).WithServiceAccountStateWriter(writer)
		h := saapp.NewHandler(nil, nil, nil, nil, nil, disable, enable)
		if enabled {
			op, err := h.Enable(caller, &iamv1.EnableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)})
			require.NoError(t, err)
			require.NotEmpty(t, op.GetId())
			return op.GetId()
		}
		op, err := h.Disable(caller, &iamv1.DisableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)})
		require.NoError(t, err)
		require.NotEmpty(t, op.GetId())
		return op.GetId()
	}
	cutoff := func(t *testing.T) time.Time {
		t.Helper()
		var result time.Time
		require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT revoke_before FROM ONLY kaname.minted_token_revocations
			WHERE subject=$1 AND reason='owner is no longer active'`, w.sa.ID).Scan(&result))
		return result
	}

	for _, tc := range []struct {
		name           string
		initialEnabled bool
	}{
		{name: "disable overtakes enable", initialEnabled: true},
		{name: "no-op disable overtakes enable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial := start(t, w.factory, tc.initialEnabled)
			requirePublicSAStateResult(t, w, awaitOperation(t, ctx, repo, initial), tc.initialEnabled)

			barrier, release := pauseSAStateWriter(w.factory)
			defer release()
			pending := start(t, barrier, true)
			barrier.wait(t)
			originalEpoch := requireSAStateAdmission(t, w, pending, true)

			auditsBefore := countPublicSAStateAudits(t, w, "iam.service_account.disabled")
			revoke := start(t, w.factory, false)
			requireSAStateAdmission(t, w, revoke, false)
			requirePublicSAStateResult(t, w, awaitDelegatedOperation(t, ctx, repo, revoke), false)
			require.Equal(t, auditsBefore+1, countPublicSAStateAudits(t, w, "iam.service_account.disabled"))
			before := saStateSnapshot(t, w)
			disabledCutoff := cutoff(t)
			release()

			stale := awaitOperation(t, ctx, repo, pending)
			require.EqualValues(t, codes.FailedPrecondition, stale.Error.GetCode(), "%v", stale.Error)
			require.Nil(t, stale.Response)
			require.Equal(t, before, saStateSnapshot(t, w))

			auditsBefore = countPublicSAStateAudits(t, w, "iam.service_account.enabled")
			fresh := start(t, w.factory, true)
			require.NotEqual(t, originalEpoch, requireSAStateAdmission(t, w, fresh, true))
			requirePublicSAStateResult(t, w, awaitOperation(t, ctx, repo, fresh), true)
			require.Equal(t, auditsBefore+1, countPublicSAStateAudits(t, w, "iam.service_account.enabled"))
			require.Equal(t, disabledCutoff, cutoff(t))
		})
	}

	t.Run("enable overtakes disable", func(t *testing.T) {
		initial := start(t, w.factory, false)
		requirePublicSAStateResult(t, w, awaitOperation(t, ctx, repo, initial), false)
		originalCutoff := cutoff(t)

		barrier, release := pauseSAStateWriter(w.factory)
		defer release()
		pending := start(t, barrier, false)
		barrier.wait(t)
		requireSAStateAdmission(t, w, pending, false)

		restore := start(t, w.factory, true)
		requireSAStateAdmission(t, w, restore, true)
		requirePublicSAStateResult(t, w, awaitDelegatedOperation(t, ctx, repo, restore), true)
		require.Equal(t, originalCutoff, cutoff(t))
		release()

		requirePublicSAStateResult(t, w, awaitOperation(t, ctx, repo, pending), false)
		require.True(t, cutoff(t).After(originalCutoff))
	})
}

func requireSAStateAdmission(t *testing.T, w saStateWorld, opID string, enabled bool) string {
	t.Helper()
	var epoch *string
	var epochPair bool
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT a.expected_sa_epoch::text,
		COALESCE(jsonb_typeof(a.expected_sa_epoch->0)='string' AND jsonb_typeof(a.expected_sa_epoch->1)='number', false)
		FROM ONLY kaname.operation_admissions a
		WHERE a.operation_id=$1 AND a.target_type='iam.serviceAccount' AND a.target_id=$2
		AND a.account_id=$3 AND a.target_generation IS NOT NULL AND a.execution_login IS NOT NULL`,
		opID, w.sa.ID, w.sa.AccountID).Scan(&epoch, &epochPair))
	if !enabled {
		require.Nil(t, epoch)
		return ""
	}
	require.NotNil(t, epoch)
	require.True(t, epochPair)
	return *epoch
}

func countPublicSAStateAudits(t *testing.T, w saStateWorld, event string) int {
	t.Helper()
	var count int
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT count(*) FROM ONLY kaname.audit_outbox
		WHERE event_type=$1 AND tenant_account_id=$2 AND event_payload->>'resource_id'=$3
		AND event_payload->>'actor'=$4`, event, w.sa.AccountID, w.sa.ID, w.actor).Scan(&count))
	return count
}

func requirePublicSAStateResult(t *testing.T, w saStateWorld, op *operations.Operation, enabled bool) {
	t.Helper()
	require.Nil(t, op.Error, "%v", op.Error)
	require.Equal(t, w.actor, op.Principal.ID)
	if enabled {
		var metadata iamv1.EnableServiceAccountMetadata
		require.NoError(t, op.Metadata.UnmarshalTo(&metadata))
		require.Equal(t, string(w.sa.ID), metadata.GetServiceAccountId())
		require.Equal(t, string(w.sa.AccountID), metadata.GetAccountId())
	} else {
		var metadata iamv1.DisableServiceAccountMetadata
		require.NoError(t, op.Metadata.UnmarshalTo(&metadata))
		require.Equal(t, string(w.sa.ID), metadata.GetServiceAccountId())
		require.Equal(t, string(w.sa.AccountID), metadata.GetAccountId())
	}
	var result iamv1.ServiceAccount
	require.NoError(t, op.Response.UnmarshalTo(&result))
	require.Equal(t, string(w.sa.ID), result.GetId())
	require.Equal(t, string(w.sa.AccountID), result.GetAccountId())
	require.Equal(t, enabled, result.GetEnabled())
	require.Equal(t, enabled, saStateEnabled(t, w))
	var matched int
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT count(*) FROM ONLY kaname.audit_outbox e
 JOIN ONLY kaname.operations o ON o.id=$1 AND o.done AND o.error_code IS NULL AND e.xmin=o.xmin
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id AND a.xmin=o.xmin AND a.sa_window IS NOT NULL
 JOIN ONLY kaname.service_accounts s ON s.id=a.target_id AND s.xmin=o.xmin AND s.enabled=$2
 WHERE e.tenant_account_id=a.account_id AND e.event_payload->>'operation_id'=o.id
   AND e.event_payload->>'actor'=o.principal_id AND e.event_payload->>'actor_type'=o.principal_type
   AND e.event_payload->>'resource_id'=s.id AND (e.event_payload->>'enabled')::boolean=s.enabled`,
		op.ID, enabled).Scan(&matched))
	require.Equal(t, 1, matched, "result, receipt, state and audit must commit together")
}

type pausedSAStateWriter struct {
	*pg.ServiceAccountStateWriters
	entered, proceed chan struct{}
	notify           sync.Once
}

func pauseSAStateWriter(writer *pg.ServiceAccountStateWriters) (*pausedSAStateWriter, func()) {
	p := &pausedSAStateWriter{ServiceAccountStateWriters: writer, entered: make(chan struct{}), proceed: make(chan struct{})}
	return p, sync.OnceFunc(func() { close(p.proceed) })
}

func (p *pausedSAStateWriter) wait(t *testing.T) {
	t.Helper()
	select {
	case <-p.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not reach the service account state writer")
	}
}

func (p *pausedSAStateWriter) ServiceAccountStateWriter(ctx context.Context, id domain.ServiceAccountID, enabled bool, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	p.notify.Do(func() { close(p.entered) })
	select {
	case <-p.proceed:
		return p.ServiceAccountStateWriters.ServiceAccountStateWriter(ctx, id, enabled, actor)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
