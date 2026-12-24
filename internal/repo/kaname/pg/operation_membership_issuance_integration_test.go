// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestMembershipSelfRemovalUsesHeldIssuanceDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	ctx := r.ctx
	account := domain.AccountID(r.a)
	actor := domain.UserID(seedMemberUser(t, ctx, r.admin, r.a, "self-removal-issuance"))
	for _, id := range []domain.AccountID{account, domain.AccountID(r.b)} {
		seedMembership(t, ctx, r.admin, actor, id, "ACTIVE")
	}
	_, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, actor)
	require.NoError(t, err)
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), actor, "synthetic-self-removal-factor", domain.LoginMethodStateActive)
	// Give the actor a platform grant so the membership carries no binding.
	_, err = r.admin.Exec(ctx, `WITH granted AS (
 INSERT INTO kaname.cluster_admin_grants(id,cluster_id,subject_type,subject_id,granted_by)
 VALUES($1,$2,'user',$3,(SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$4))
 RETURNING cluster_id,subject_id
 ) INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 SELECT 'cluster',cluster_id,'system_admin','user:'||subject_id FROM granted
 UNION ALL SELECT 'account',$4,'cluster','cluster:'||$2
 ON CONFLICT DO NOTHING`, domain.NewKac127ID(domain.PrefixClusterAdminGrant), domain.ClusterSingletonID, actor, account)
	require.NoError(t, err)
	require.NoError(t, owner.PrepareAuthorityBundle(ctx, r.bundle))

	operator := delegationNativeDoor{r: r}
	allowed, err := operator.Check(ctx, "user:"+string(actor), "member_remover", "account:"+r.a)
	require.NoError(t, err)
	require.True(t, allowed)
	writer, err := pg.NewHumanAdmissionParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})
	logins := twoOperationLogins(t, r.admin)
	scene := logins.first.ctx
	scene.UserID = string(actor)
	reply, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)

	for _, tc := range []struct {
		name        string
		tag         string
		nonce       int
		expiring    bool
		afterFinish bool
	}{
		{name: "expiry_between_remove_and_finish", tag: "mrexp", nonce: 0x6a80, expiring: true},
		{name: "expiry_between_finish_and_commit", tag: "mrexc", nonce: 0x6a88, expiring: true, afterFinish: true},
		{name: "live_self_removal", tag: "mrlive", nonce: 0x6a90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			login := sharedMembershipRefusalLogin(t, r, logins, scene, account, tc.tag, tc.nonce)
			var deadline time.Time
			if tc.expiring {
				require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.access_tokens
 SET expires_at=clock_timestamp()+interval '5 seconds' WHERE jti=$1 RETURNING expires_at`, login.at.JTI).Scan(&deadline))
			}
			caller := logins.presented(t, login)
			op := operationFor(t, caller, &iamv1.RemoveUserFromAccountMetadata{UserId: string(actor), AccountId: string(account)})
			change, err := ops.AdmitMembershipChange(caller, op, "")
			require.NoError(t, err)
			claimed, err := ops.ClaimForExecution(ctx, op.ID)
			require.NoError(t, err)
			require.True(t, claimed)
			work := operations.WithPrincipal(ctx, op.Principal)
			w, err := writer.IdentityLifecycleWriter(work, kaname.IdentityRemoveFromAccount, actor)
			require.NoError(t, err)
			defer func() { _ = w.Rollback(work) }()
			finish, err := change.Begin(work, w, actor, account)
			require.NoError(t, err)
			removed, err := w.UsersW().RemoveMembership(work, actor, account)
			require.NoError(t, err)
			require.True(t, removed)
			if tc.expiring {
				if tc.afterFinish {
					require.NoError(t, finish(work, reply))
				}
				clockCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				var live bool
				require.NoError(t, r.admin.QueryRow(clockCtx, `SELECT clock_timestamp() < $1::timestamptz`, deadline).Scan(&live))
				require.True(t, live, "the issuance must still be live when the membership is removed")
				_, err = r.admin.Exec(clockCtx, `SELECT pg_sleep(greatest(0,extract(epoch FROM
 ($1::timestamptz-clock_timestamp())))::double precision)`, deadline)
				require.NoError(t, err)
				if tc.afterFinish {
					var failure *pgconn.PgError
					require.ErrorAs(t, w.Commit(work), &failure)
					require.Equal(t, "40001", failure.Code)
					require.Equal(t, "operation_sa_window", failure.ConstraintName)
				} else {
					require.Equal(t, codes.PermissionDenied, status.Code(finish(work, reply)))
					require.NoError(t, w.Rollback(work))
				}
			} else {
				require.NoError(t, finish(work, reply))
				require.NoError(t, w.Commit(work))
			}

			var inA, inB bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2),
 EXISTS(SELECT FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$3)`, actor, account, r.b).Scan(&inA, &inB))
			require.Equal(t, tc.expiring, inA)
			require.True(t, inB)
			var stamped bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT sa_window IS NOT NULL
 FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, op.ID).Scan(&stamped))
			require.Equal(t, !tc.expiring, stamped)
			receipt, err := ops.Get(ctx, op.ID)
			require.NoError(t, err)
			require.Equal(t, !tc.expiring, receipt.Done)
			if tc.expiring {
				require.Nil(t, receipt.Response)
			} else {
				require.NoError(t, receipt.Response.UnmarshalTo(&emptypb.Empty{}))
			}
		})
	}
}
