// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestOperationTarget_PublicServiceAccountDisableLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	w := prepareSAStateFixtureWithCarrier(t, false, false, false, domain.SubjectTypeServiceAccount)
	ctx := w.r.ctx
	other := w
	other.sa = seedSA(t, ctx, lifecycleOwner(w.r), w.sa.AccountID, "state-login-target")
	source := rolePolicyCatalog(t, w.r)
	reconciler := reconcile.New(pg.NewReconcileAdapter(w.r.admin, source), slog.Default(), source)
	for _, binding := range []domain.AccessBindingID{w.binding, w.selfBinding} {
		require.NoError(t, reconciler.ReconcileBinding(ctx, binding))
	}

	logins := twoOperationLogins(t, w.r.admin)
	scene := logins.first.ctx
	scene.UserID = w.actor
	lmTOTP(t, pg.NewLoginMethodRepo(w.r.admin), domain.UserID(w.actor), "synthetic-sa-state-login-totp", domain.LoginMethodStateActive)
	staleHuman := membershipTOTPLogin(t, w.r, logins, scene, w.sa.AccountID, "sastale", 0x4c10, 6*time.Minute, false)
	freshHuman := membershipTOTPLogin(t, w.r, logins, scene, w.sa.AccountID, "safresh", 0x4c20, 8*time.Minute, true)

	assertions := assertionFixture{pool: w.r.admin, user: w.actor, sva: string(w.sa.ID)}
	contour := ctBuildWithClock(t, assertions, time.Now)
	issueMachine := func() (string, domain.SAOAuthClientID) {
		t.Helper()
		id := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
		key := ctNewKey(t)
		assertions.seedSAClient(t, string(id), key.publicPEM, tokenpolicy.AlgES256)
		code, reply := ctPost(t, contour.endpoint, ctAssertion(t, key, string(id), "state-"+string(id), time.Now().UTC()))
		require.Equal(t, http.StatusOK, code)
		bearer, _ := reply["access_token"].(string)
		require.True(t, bearer != "", "issuer returned an access token")
		return bearer, id
	}
	revokedToken, revokedID := issueMachine()
	liveToken, liveID := issueMachine()
	w.activate(t)
	ops, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	t.Cleanup(func() {
		wait, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		require.NoError(t, operations.Wait(wait))
	})

	readerConfig := presentedcred.Config{
		Issuer: ctIssuer, Audience: ctAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: contour.keys, Revocations: pg.NewMintedTokenRevocationRepo(w.r.runtime), RevocationCacheTTL: time.Minute,
	}
	reader, err := presentedcred.New(readerConfig)
	require.NoError(t, err)

	disable := func(caller context.Context, writer kaname.ServiceAccountStateWriterFactory, target domain.ServiceAccountID) (string, error) {
		command := saapp.NewDisableServiceAccountUseCase(w.full, ops).WithServiceAccountStateWriter(writer)
		h := saapp.NewHandler(nil, nil, nil, nil, nil, command, nil)
		op, err := h.Disable(caller, &iamv1.DisableServiceAccountRequest{ServiceAccountId: string(target)})
		return op.GetId(), err
	}
	requireDenied := func(t *testing.T, id, before string) {
		t.Helper()
		denied := awaitOperation(t, ctx, ops, id)
		require.EqualValues(t, codes.PermissionDenied, denied.Error.GetCode(), "%v", denied.Error)
		require.Nil(t, denied.Response)
		require.Equal(t, before, saStateSnapshot(t, other))
	}

	t.Run("human factor must be fresh at admission and execution", func(t *testing.T) {
		before := saStateSnapshot(t, other)
		caller := logins.presented(t, staleHuman)
		principal, err := authzguard.RequirePublicPrincipalACR(caller, "2")
		require.NoError(t, err)
		require.Equal(t, w.actor, principal.ID)
		refused, err := disable(caller, w.factory, other.sa.ID)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Empty(t, refused)
		require.Equal(t, before, saStateSnapshot(t, other))

		barrier, release := pauseSAStateWriter(w.factory)
		defer release()
		id, err := disable(logins.presented(t, freshHuman), barrier, other.sa.ID)
		require.NoError(t, err)
		require.NotEmpty(t, id)
		barrier.wait(t)
		requireSAStateAdmission(t, other, id, false)
		changed, err := w.r.admin.Exec(ctx, `UPDATE ONLY kaname.human_sessions
			SET second_factor_verified_at=clock_timestamp()-interval '6 minutes' WHERE id=$1`, freshHuman.ctx.SessionID)
		require.NoError(t, err)
		require.EqualValues(t, 1, changed.RowsAffected())
		before = saStateSnapshot(t, other)
		release()
		requireDenied(t, id, before)
	})

	t.Run("revoked machine key cannot disable another service account", func(t *testing.T) {
		caller, err := presentSAStateMachine(ctx, reader, revokedToken)
		require.NoError(t, err)
		requireSAStateMachineLogin(t, caller, w.sa.ID, revokedID)

		barrier, release := pauseSAStateWriter(w.factory)
		defer release()
		id, err := disable(caller, barrier, other.sa.ID)
		require.NoError(t, err)
		require.NotEmpty(t, id)
		barrier.wait(t)
		requireSAStateStandingAdmission(t, other, w.sa.ID, id)

		tx := mustBeginTx(t, ctx, w.r.runtime)
		defer func() { _ = tx.Rollback(ctx) }()
		_, _, removed, err := pg.NewSAOAuthClientRepo(w.r.runtime).DeleteOwnedByID(ctx, tx, w.sa.ID, revokedID)
		require.NoError(t, err)
		require.True(t, removed)
		require.NoError(t, tx.Commit(ctx))
		before := saStateSnapshot(t, other)
		release()
		requireDenied(t, id, before)

		caller, err = presentSAStateMachine(ctx, reader, liveToken)
		require.NoError(t, err)
		requireSAStateMachineLogin(t, caller, w.sa.ID, liveID)
		control, err := disable(caller, w.factory, other.sa.ID)
		require.NoError(t, err)
		machineTarget := other
		machineTarget.actor = string(w.sa.ID)
		requirePublicSAStateResult(t, machineTarget, awaitOperation(t, ctx, ops, control), false)
	})

	t.Run("machine can disable itself under its held login", func(t *testing.T) {
		require.True(t, saStateEnabled(t, w))
		caller, err := presentSAStateMachine(ctx, reader, liveToken)
		require.NoError(t, err)
		standing := requireSAStateMachineLogin(t, caller, w.sa.ID, liveID)
		self := w
		self.actor = string(w.sa.ID)
		before := countPublicSAStateAudits(t, self, "iam.service_account.disabled")

		id, err := disable(caller, w.factory, w.sa.ID)
		require.NoError(t, err)
		requireSAStateStandingAdmission(t, self, w.sa.ID, id)
		result := awaitOperation(t, ctx, ops, id)
		require.Equal(t, string(domain.SubjectTypeServiceAccount), result.Principal.Type)
		requirePublicSAStateResult(t, self, result, false)
		require.Equal(t, before+1, countPublicSAStateAudits(t, self, "iam.service_account.disabled"))

		var cutoff time.Time
		require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT revoke_before FROM ONLY kaname.minted_token_revocations
			WHERE subject=$1 AND reason='owner is no longer active' AND revoked_by='kaname:owner-deactivated'`, w.sa.ID).Scan(&cutoff))
		require.GreaterOrEqual(t, cutoff.Unix(), standing.IssuedAt)

		// A separate reader observes the durable revocation without a cached verdict.
		fresh, err := presentedcred.New(readerConfig)
		require.NoError(t, err)
		after, err := presentSAStateMachine(ctx, fresh, liveToken)
		require.Nil(t, after)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
	})
}

func presentSAStateMachine(ctx context.Context, reader *presentedcred.Reader, bearer string) (context.Context, error) {
	incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+bearer))
	var caller context.Context
	_, err := reader.UnaryOver(nil)(incoming, nil, &grpc.UnaryServerInfo{FullMethod: iamv1.ServiceAccountService_Disable_FullMethodName},
		func(c context.Context, _ any) (any, error) {
			caller = c
			return nil, nil
		})
	return caller, err
}

func requireSAStateMachineLogin(t *testing.T, ctx context.Context, machine domain.ServiceAccountID, key domain.SAOAuthClientID) presentedcred.Standing {
	t.Helper()
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	require.NoError(t, err)
	require.Equal(t, string(domain.SubjectTypeServiceAccount), principal.Type)
	require.Equal(t, string(machine), principal.ID)
	proof, verified := presentedcred.VerifiedStanding(ctx, principal)
	require.True(t, verified)
	require.Equal(t, string(key), proof.ClientID)
	require.False(t, proof.Basic)
	require.Positive(t, proof.IssuedAt)
	require.Greater(t, proof.ExpiresAt, proof.IssuedAt)
	return proof
}

func requireSAStateStandingAdmission(t *testing.T, w saStateWorld, machine domain.ServiceAccountID, opID string) {
	t.Helper()
	var standing, session bool
	require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `SELECT execution_standing IS NOT NULL, execution_login IS NOT NULL
		FROM ONLY kaname.operation_admissions WHERE operation_id=$1 AND target_type='iam.serviceAccount'
		AND target_id=$2 AND account_id=$3 AND principal_type='service_account' AND principal_id=$4`,
		opID, w.sa.ID, w.sa.AccountID, machine).Scan(&standing, &session))
	require.True(t, standing)
	require.False(t, session)
}
