// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/credsecret"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestMembershipRemovalUsesHeldStandingCredential(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	ctx, cancel := context.WithTimeout(r.ctx, 45*time.Second)
	defer cancel()
	account := domain.AccountID(r.a)
	person := domain.UserID(seedMemberUser(t, ctx, r.admin, r.a, "standing-removal-person"))
	issuedPerson := domain.UserID(seedMemberUser(t, ctx, r.admin, r.a, "standing-removal-issued-person"))
	for _, member := range []domain.UserID{person, issuedPerson} {
		for _, id := range []domain.AccountID{account, domain.AccountID(r.b)} {
			seedMembership(t, ctx, r.admin, member, id, "ACTIVE")
		}
	}
	machine := domain.ServiceAccountID(seedSAID(t, ctx, r.admin, r.a, "standing-removal-operator"))
	granter := bindingPublicOwner(t, r)
	grantMembershipRemovalMachine(t, ctx, r, machine, granter)
	require.NoError(t, owner.PrepareAuthorityBundle(ctx, r.bundle))
	checkMembershipRemovalMachine(t, ctx, r, machine)
	writer, err := pg.NewHumanAdmissionParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})
	keys := pg.NewSAOAuthClientRepo(r.runtime)
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: assertionIssuer, Audience: presentedAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: issuanceKeys{}, Revocations: pg.NewMintedTokenRevocationRepo(r.runtime), RevocationCacheTTL: time.Second,
		BasicCredentials: newBasicAuthority(t, r.runtime),
	})
	require.NoError(t, err)
	reply, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)

	present := func(t *testing.T, credentials *presentedcred.Reader, bearer string) (context.Context, presentedcred.Standing) {
		t.Helper()
		incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+bearer))
		var caller context.Context
		_, err := credentials.UnaryOver(nil)(incoming, nil, &grpc.UnaryServerInfo{FullMethod: iamv1.UserService_RemoveFromAccount_FullMethodName},
			func(verified context.Context, _ any) (any, error) {
				caller = verified
				return nil, nil
			})
		require.NoError(t, err)
		principal, err := authzguard.RequirePublicPrincipalACR(caller, "2")
		require.NoError(t, err)
		require.Equal(t, "service_account", principal.Type)
		require.Equal(t, string(machine), principal.ID)
		proof, verified := presentedcred.VerifiedStanding(caller, principal)
		require.True(t, verified)
		return caller, proof
	}
	admit := func(t *testing.T, caller context.Context, member domain.UserID) (operations.Operation, kaname.MembershipChange) {
		t.Helper()
		op := operationFor(t, caller, &iamv1.RemoveUserFromAccountMetadata{UserId: string(member), AccountId: r.a})
		change, err := ops.AdmitMembershipChange(caller, op, "")
		require.NoError(t, err)
		var held bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT execution_standing IS NOT NULL AND execution_login IS NULL
 FROM ONLY kaname.operation_admissions WHERE operation_id=$1 AND account_id=$2
   AND principal_type='service_account' AND principal_id=$3`, op.ID, account, machine).Scan(&held))
		require.True(t, held, "admission must keep the original standing proof")
		return op, change
	}
	admitBasic := func(t *testing.T, lifetime time.Duration) (operations.Operation, kaname.MembershipChange, domain.SAOAuthClientID, time.Time) {
		t.Helper()
		id := domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
		secret, hash, err := credsecret.Mint(string(id))
		require.NoError(t, err)
		var deadline time.Time
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()+make_interval(secs=>$1)`, lifetime.Seconds()).Scan(&deadline))
		tx := mustBeginTx(t, ctx, r.runtime)
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		_, err = keys.Insert(ctx, tx, domain.ServiceAccountOAuthClient{
			ID: id, SvaID: machine, CreatedByUserID: domain.UserID(granter),
			CredentialKind: domain.CredentialKindSecret, ExpiresAt: &deadline, SecretHash: hash,
		})
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))

		caller, proof := present(t, reader, secret)
		require.Equal(t, presentedcred.Standing{ClientID: string(id), Basic: true}, proof)
		op, change := admit(t, caller, person)
		return op, change, id, deadline
	}
	open := func(t *testing.T, op operations.Operation, member domain.UserID) (context.Context, kaname.Writer) {
		t.Helper()
		claimed, err := ops.ClaimForExecution(ctx, op.ID)
		require.NoError(t, err)
		require.True(t, claimed)
		work := operations.WithPrincipal(ctx, op.Principal)
		w, err := writer.IdentityLifecycleWriter(work, kaname.IdentityRemoveFromAccount, member)
		require.NoError(t, err)
		t.Cleanup(func() { _ = w.Rollback(work) })
		return work, w
	}
	assertMembership := func(t *testing.T, member domain.UserID, presentInA bool) {
		t.Helper()
		var inA, inB bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2),
 EXISTS(SELECT FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$3)`, member, account, r.b).Scan(&inA, &inB))
		require.Equal(t, presentInA, inA)
		require.True(t, inB)
	}
	assertResult := func(t *testing.T, id string, member domain.UserID, done bool) {
		t.Helper()
		assertMembership(t, member, !done)
		result, err := ops.Get(ctx, id)
		require.NoError(t, err)
		require.Equal(t, done, result.Done)
		if done {
			require.Nil(t, result.Error)
			require.NotNil(t, result.Response)
			require.NoError(t, result.Response.UnmarshalTo(&emptypb.Empty{}))
		} else {
			require.Nil(t, result.Response)
		}
	}

	t.Run("revoked_key_after_admission", func(t *testing.T) {
		op, change, id, _ := admitBasic(t, time.Hour)
		tx := mustBeginTx(t, ctx, r.runtime)
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		_, _, removed, err := keys.DeleteOwnedByID(ctx, tx, machine, id)
		require.NoError(t, err)
		require.True(t, removed)
		require.NoError(t, tx.Commit(ctx))
		var enabled bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT enabled FROM ONLY kaname.service_accounts WHERE id=$1`, machine).Scan(&enabled))
		require.True(t, enabled)
		checkMembershipRemovalMachine(t, ctx, r, machine)

		work, w := open(t, op, person)
		_, err = change.Begin(work, w, person, account)
		require.Equal(t, codes.PermissionDenied, status.Code(shared.MapRepoErr(err)), "%v", err)
		require.NoError(t, w.Rollback(work))
		assertResult(t, op.ID, person, false)
	})

	apply := func(t *testing.T, op operations.Operation, change kaname.MembershipChange, member domain.UserID) (context.Context, kaname.Writer) {
		t.Helper()
		work, w := open(t, op, member)
		finish, err := change.Begin(work, w, member, account)
		require.NoError(t, err)
		removed, err := w.UsersW().RemoveMembership(work, member, account)
		require.NoError(t, err)
		require.True(t, removed)
		require.NoError(t, finish(work, reply))
		return work, w
	}
	t.Run("key_expires_between_finish_and_commit", func(t *testing.T) {
		op, change, _, deadline := admitBasic(t, 12*time.Second)
		work, w := apply(t, op, change, person)
		// The writer still holds the only runtime connection.
		assertMembership(t, person, true)
		var pending bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT NOT done AND response_type IS NULL AND response_data IS NULL
 FROM ONLY kaname.operations WHERE id=$1`, op.ID).Scan(&pending))
		require.True(t, pending)
		var live bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, deadline).Scan(&live))
		require.True(t, live, "the physical key must still be live after the successful terminal write")
		_, err := r.admin.Exec(ctx, `SELECT pg_sleep(greatest(0,
 extract(epoch FROM ($1::timestamptz+interval '1 millisecond'-clock_timestamp())))::double precision)`, deadline)
		require.NoError(t, err)
		var failure *pgconn.PgError
		require.ErrorAs(t, w.Commit(work), &failure)
		require.Equal(t, "40001", failure.Code)
		require.Equal(t, "operation_sa_window", failure.ConstraintName)
		assertResult(t, op.ID, person, false)
	})

	t.Run("live_key", func(t *testing.T) {
		op, change, _, _ := admitBasic(t, time.Hour)
		work, w := apply(t, op, change, person)
		require.NoError(t, w.Commit(work))
		assertResult(t, op.ID, person, true)
	})

	t.Run("live_issued_token", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		issued, issue := newStandingServiceTestIssuer(t, r, granter, string(machine), logger)
		bearer, key := issue(t)
		caller, proof := present(t, issued, bearer)
		require.False(t, proof.Basic)
		require.Equal(t, key, proof.ClientID)
		require.NotEmpty(t, proof.Issuance)
		require.Positive(t, proof.IssuedAt)
		require.Greater(t, proof.ExpiresAt, proof.IssuedAt)

		op, change := admit(t, caller, issuedPerson)
		work, w := apply(t, op, change, issuedPerson)
		require.NoError(t, w.Commit(work))
		assertResult(t, op.ID, issuedPerson, true)
		var deadline time.Time
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT (sa_window->>'until')::timestamptz
 FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, op.ID).Scan(&deadline))
		require.True(t, deadline.Equal(time.Unix(proof.ExpiresAt, 0)), "the confirmed interval ends at the original token's expiry")
	})
}

func grantMembershipRemovalMachine(t *testing.T, ctx context.Context, r protocolRig, machine domain.ServiceAccountID, granter string) {
	t.Helper()
	tx := mustBeginTx(t, ctx, r.admin)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, granted, err := pg.NewClusterAdminGrantWriter(r.admin).Grant(ctx, tx, domain.GrantSubjectTypeServiceAccount, domain.SubjectID(machine), granter)
	require.NoError(t, err)
	require.True(t, granted)
	cluster := "cluster:" + domain.ClusterSingletonID
	require.NoError(t, pg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
		{User: "service_account:" + string(machine), Relation: "system_admin", Object: cluster},
		{User: cluster, Relation: "cluster", Object: "account:" + r.a},
	}))
	require.NoError(t, tx.Commit(ctx))
}

func checkMembershipRemovalMachine(t *testing.T, ctx context.Context, r protocolRig, machine domain.ServiceAccountID) {
	t.Helper()
	door := delegationNativeDoor{r: r}
	allowed, err := door.Check(ctx, "service_account:"+string(machine), "member_remover", "account:"+r.a)
	require.NoError(t, err)
	require.True(t, allowed)
}
