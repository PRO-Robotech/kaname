// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

func TestMembershipCreateRechecksEditorDeadlineBeforeCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, tc := range []struct {
		name      string
		lifetime  string
		waitUntil bool
	}{
		{name: "expires_after_writing", lifetime: "5 seconds", waitUntil: true},
		{name: "live_through_commit", lifetime: "1 hour"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInviteDecisionFixture(t)
			r := f.r
			ctx := r.ctx
			account := domain.AccountID(r.a)
			grant := grantInviteAccountAdmin(t, f)
			projectGrant := grantInviteScopeAdmin(t, f, domain.ScopeAnchor{Type: "project", ID: string(f.project)})
			// The account-admin binding is the only live source of editor on A.
			// The project binding independently authorizes the optional role.
			res, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.access_bindings
SET status='REVOKED',revoked_at=clock_timestamp() WHERE id=$1`, f.editor)
			require.NoError(t, err)
			require.EqualValues(t, 1, res.RowsAffected())

			logins := twoOperationLogins(t, r.admin)
			scene := logins.first.ctx
			scene.UserID = f.actor
			lmTOTP(t, pg.NewLoginMethodRepo(r.admin), domain.UserID(f.actor), "synthetic-create-deadline-factor", domain.LoginMethodStateActive)
			login := sharedMembershipRefusalLogin(t, r, logins, scene, account, "memdstmp", 0x5f10)
			caller, cancelCaller := context.WithTimeout(metadata.AppendToOutgoingContext(ctx,
				presentedcred.MetadataKey, "Bearer "+login.at.Token), 25*time.Second)
			defer cancelCaller()
			ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
			require.NoError(t, err)
			ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
				return r.bundle, nil, nil
			})

			type pendingWrite struct {
				user       domain.UserID
				membership domain.MembershipID
				binding    domain.AccessBindingID
				decisionAt time.Time
			}
			wrote := make(chan pendingWrite, 1)
			finished := make(chan error, 1)
			release := make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer func() {
				resume()
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
				defer cancel()
				if err := operations.Wait(cleanup); err != nil {
					t.Errorf("wait for invite worker: %v", err)
				}
			}()
			observed := inviteObservedRunner{base: f.runner}
			observed.run = func(ctx context.Context, in user.InviteDecisionIntent, body func(context.Context, user.InviteMutationWriter, user.PreparedInvite) error) error {
				bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				err := observed.base.RunInviteDecision(bounded, in, func(ctx context.Context, w user.InviteMutationWriter, p user.PreparedInvite) error {
					if err := body(ctx, w, p); err != nil {
						return err
					}
					member, err := w.Users().Membership(ctx, p.RecipientID(), account)
					if err != nil {
						return fmt.Errorf("read prepared membership after writing: %w", err)
					}
					if member.State != domain.MembershipStatePending || p.Binding().ID == "" {
						return fmt.Errorf("expected a pending membership and its prepared project binding")
					}
					select {
					case wrote <- pendingWrite{user: p.RecipientID(), membership: member.ID, binding: p.Binding().ID, decisionAt: p.DecisionAt()}:
					case <-ctx.Done():
						return ctx.Err()
					}
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				})
				select {
				case finished <- err:
				default:
				}
				return err
			}
			limit := outboxtypes.InviteMailRateLimit{MaxPerWindow: 3, Window: time.Hour}
			uc := user.NewInviteUserUseCase(r.repo, ops, delegationNativeDoor{r: r}).WithInviteDecisions(observed).
				WithInviteTTL(time.Hour).WithInviteMailRateLimit(limit, nil)
			// Read receipts with the same runtime role on a separate connection.
			// The paused writer holds the fixture's single writer connection.
			readPool, err := pgxpool.NewWithConfig(ctx, r.runtime.Config())
			require.NoError(t, err)
			t.Cleanup(readPool.Close)
			publicOps, err := pg.NewOperationRepo(readPool, shared.NewTerminalRefusalRepo(operations.NewRepo(readPool, "kaname")))
			require.NoError(t, err)
			conn, _ := operationWireReader(t, logins, publicOps.PublicReads(), func(s *grpc.Server) {
				iamv1.RegisterMembershipServiceServer(s, membershipapp.NewHandler(nil, nil, nil, uc))
			})
			client := iamv1.NewMembershipServiceClient(conn)
			email := domain.Email("create-deadline@example.test")
			var expiration time.Time
			require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.access_bindings
SET expires_at=clock_timestamp()+$2::interval WHERE id=$1 RETURNING expires_at`, grant, tc.lifetime).Scan(&expiration))
			before := inviteAllArtifacts(t, r)
			admitted, err := client.Create(caller, &iamv1.CreateMembershipRequest{
				AccountId: r.a, Email: string(email), ProjectId: string(f.project), RoleId: string(f.role),
			})
			require.NoError(t, err)
			require.NotEmpty(t, admitted.GetId())

			var staged pendingWrite
			select {
			case staged = <-wrote:
			case err := <-finished:
				t.Fatalf("invite runner finished before reaching the after-write barrier: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("invite worker did not reach the after-write barrier")
			}
			require.True(t, staged.decisionAt.Before(expiration), "the grant must cover the initial decision")
			poll := operationpb.NewOperationServiceClient(conn)
			req := &operationpb.GetOperationRequest{OperationId: admitted.GetId()}
			pending, err := poll.Get(caller, req)
			require.NoError(t, err)
			require.False(t, pending.GetDone(), "the barrier must precede completion of the operation")
			if tc.waitUntil {
				clockCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				_, err = r.admin.Exec(clockCtx, `SELECT pg_sleep(
greatest(0,extract(epoch FROM ($1::timestamptz-clock_timestamp())))::double precision)`, expiration)
				require.NoError(t, err)
			}
			var live, liveProject bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 clock_timestamp()<(SELECT expires_at FROM ONLY kaname.access_bindings WHERE id=$1),
 EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=$2 AND revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at>clock_timestamp()))`, grant, projectGrant).Scan(&live, &liveProject))
			require.Equal(t, !tc.waitUntil, live)
			require.True(t, liveProject)
			resume()

			done := awaitOperation(t, ctx, ops, admitted.GetId())
			public, err := poll.Get(caller, req)
			require.NoError(t, err)
			require.True(t, public.GetDone())
			if tc.waitUntil {
				require.EqualValues(t, codes.PermissionDenied, done.Error.GetCode(), "%v", done.Error)
				require.EqualValues(t, codes.PermissionDenied, public.GetError().GetCode())
				require.Nil(t, done.Response)
				require.Nil(t, public.GetResponse())
				require.Equal(t, before, inviteAllArtifacts(t, r))
				return
			}

			require.Nil(t, done.Error, "%v", done.Error)
			require.Nil(t, public.GetError())
			require.NotNil(t, done.Response)
			var member iamv1.Membership
			require.NoError(t, done.Response.UnmarshalTo(&member))
			require.Equal(t, string(staged.membership), member.GetId())
			require.Equal(t, string(staged.user), member.GetUserId())
			require.Equal(t, iamv1.Membership_PENDING, member.GetState())
			var users, pairs, mail, quota, bindings int
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM ONLY kaname.users WHERE id=$1 AND email=$2 AND invite_status='PENDING'),
 (SELECT count(*) FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$3 AND state='PENDING'),
 (SELECT count(*) FROM ONLY kaname.invite_mail_outbox WHERE resource_id=$1 AND event_type='mail.invite.send'
    AND payload->>'account_id'=$3 AND payload->>'to'=$2),
 (SELECT sent FROM ONLY kaname.invite_mail_windows WHERE kind='invite' AND recipient=$2),
 (SELECT count(*) FROM ONLY kaname.access_bindings WHERE id=$4 AND subject_id=$1
    AND resource_type='project' AND resource_id=$5 AND role_id=$6 AND status='ACTIVE')`,
				staged.user, email, account, staged.binding, f.project, f.role).Scan(&users, &pairs, &mail, &quota, &bindings))
			require.Equal(t, []int{1, 1, 1, 1, 1}, []int{users, pairs, mail, quota, bindings})
		})
	}
}
