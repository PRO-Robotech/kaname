// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestMembershipCreateRequiresGrantForNewHolder(t *testing.T) {
	for _, profile := range []string{"prepared", "active", "static_full", "published_full"} {
		t.Run(profile, func(t *testing.T) {
			f := newInviteDecisionFixture(t)
			owner := bindingPublicOwner(t, f.r)
			prior := seedMembershipAccountWithOwner(t, f.r, owner)
			target := seedMemberUser(t, f.r.ctx, f.r.admin, prior, "membership-holder")
			var email domain.Email
			require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1 RETURNING email`, target).Scan(&email))

			wrong, _ := seedInviteEditor(t, f.r, "membership-wrong-scope", "membership_wrong_scope")
			wrongScope := f
			wrongScope.actor = wrong
			grantInviteScopeAdmin(t, wrongScope, domain.ScopeAnchor{Type: "account", ID: prior})
			expired, _ := seedInviteEditor(t, f.r, "membership-expired-admin", "membership_expired_admin")
			expiredGrant := groupLifecycleBinding(t, f.r, f.r.a, expired, "membership_expired_grant",
				domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"}})
			expireBindingFixture(t, f.r, expiredGrant)

			f = installMembershipCreateProfile(t, f, profile)
			base := context.WithoutCancel(f.r.ctx)
			f.r = bindingFunctionalRequestRig(t, f.r, base)
			h := membershipapp.NewHandler(nil, nil, membershipapp.NewListMyMembershipsUseCase(f.r.repo), f.uc)
			request := &iamv1.CreateMembershipRequest{AccountId: f.r.a, Email: string(email)}
			// The same canonical owner already reads the user via the old
			// account. The invitee gains a separate account-scoped effect.
			canRead, err := (delegationNativeDoor{r: f.r}).Check(f.r.ctx, "user:"+owner, "v_get", "iam_user:"+target)
			require.NoError(t, err)
			require.True(t, canRead)
			assertMembershipHolderAccounts(t, f.r, h, target, prior)

			for _, c := range []struct{ name, actor string }{
				{"editor", f.actor}, {"wrong_scope", wrong}, {"expired_grant", expired},
			} {
				t.Run(c.name, func(t *testing.T) {
					attempt := bindingFunctionalRequestRig(t, f.r, base)
					before := inviteAllArtifacts(t, attempt)
					op, err := h.Create(declarerCtx(attempt.ctx, c.actor), request)
					require.NoError(t, err, "the editor can enter the method")
					done := awaitDelegatedOperation(t, attempt.ctx, f.ops, op.GetId())
					require.NotNil(t, done.Error)
					require.EqualValues(t, codes.PermissionDenied, done.Error.Code, done.Error.Message)
					require.Nil(t, done.Response)
					require.Equal(t, before, inviteAllArtifacts(t, attempt))
					assertMembershipHolderAccounts(t, attempt, h, target, prior)
					authorityWaitReleased(t, attempt.runtime)
				})
			}

			attempt := bindingFunctionalRequestRig(t, f.r, base)
			op, err := h.Create(declarerCtx(attempt.ctx, owner), request)
			require.NoError(t, err)
			done := awaitDelegatedOperation(t, attempt.ctx, f.ops, op.GetId())
			require.Nil(t, done.Error)
			var member iamv1.Membership
			require.NoError(t, done.Response.UnmarshalTo(&member))
			require.Equal(t, f.r.a, member.GetAccountId())
			require.Equal(t, target, member.GetUserId())
			queued := func() int {
				var count int
				require.NoError(t, attempt.admin.QueryRow(attempt.ctx, `SELECT count(*) FROM kaname.resource_reconcile_outbox
 WHERE object_type='iam.user' AND object_id=$1 AND event_type='mirror.upsert'`, target).Scan(&count))
				return count
			}
			require.Equal(t, 1, queued())
			assertMembershipHolderAccounts(t, attempt, h, target, prior, f.r.a)
			op, err = h.Create(declarerCtx(attempt.ctx, f.actor), request)
			require.NoError(t, err)
			require.Nil(t, awaitDelegatedOperation(t, attempt.ctx, f.ops, op.GetId()).Error)
			require.Equal(t, 1, queued(), "a replay preserves the accounted membership delta")
			authorityWaitReleased(t, attempt.runtime)
		})
	}
}

func seedMembershipAccountWithOwner(t *testing.T, r protocolRig, owner string) string {
	t.Helper()
	id := ids.NewID(domain.PrefixAccount)
	w, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	_, err = w.AccountsW().Insert(r.ctx, domain.Account{ID: domain.AccountID(id), Name: "prior-membership", OwnerUserID: domain.UserID(owner)})
	require.NoError(t, err)
	require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "user:" + owner, Relation: "owner", Object: "account:" + id},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + id},
	}))
	require.NoError(t, w.Commit(r.ctx))
	return id
}

func assertMembershipHolderAccounts(t *testing.T, r protocolRig, h *membershipapp.Handler, user string, want ...string) {
	t.Helper()
	ctx := declarerCtx(r.ctx, user)
	listed, err := h.ListMine(ctx, &iamv1.ListMyMembershipsRequest{})
	require.NoError(t, err)
	var accounts []string
	for _, member := range listed.GetMemberships() {
		require.Equal(t, user, member.GetUserId())
		accounts = append(accounts, member.GetAccountId())
	}
	require.ElementsMatch(t, want, accounts)
	me, err := authorizeapp.NewWhoAmIUseCase(r.repo, nil).Execute(ctx)
	require.NoError(t, err)
	accounts = accounts[:0]
	for _, account := range me.Accounts {
		accounts = append(accounts, string(account.AccountID))
	}
	require.ElementsMatch(t, want, accounts)
}

func installMembershipCreateProfile(t *testing.T, f inviteDecisionFixture, profile string) inviteDecisionFixture {
	t.Helper()
	switch profile {
	case "prepared":
	case "active":
		require.NoError(t, lifecycleOwner(f.r).ActivateAuthorityBundle(f.r.ctx, f.r.bundle))
	case "static_full", "published_full":
		var contract *kanamepg.FullWriterContract
		f.r.repo, contract = fullContractActivate(t, f.r)
		if profile == "published_full" {
			publication, err := lifecycleOwner(f.r).BootstrapCatalogPublication(f.r.ctx, f.r.bundle, nil)
			require.NoError(t, err)
			snapshot, err := kanamepg.NewCatalogRepo(f.r.runtime).LoadActivePublication(f.r.ctx)
			require.NoError(t, err)
			f.r.ctx, err = authzsnapshot.WithContext(f.r.ctx, &snapshot)
			require.NoError(t, err)
			contract, err = kanamepg.NewPublishedFullWriterContract(f.r.ctx, f.r.repo, publication)
			require.NoError(t, err)
			f.r.repo, err = f.r.repo.WithFullWriterContract(contract)
			require.NoError(t, err)
			f.r.bundle = publication.Bundle
		}
		f.r.ctx = contract.Context(f.r.ctx)
	default:
		t.Fatalf("unexpected writer profile %q", profile)
	}
	var err error
	f.runner, err = kanamepg.NewInviteDecisionRunner(f.r.ctx, f.r.repo, f.r.bundle)
	require.NoError(t, err)
	f.uc = userapp.NewInviteUserUseCase(f.r.repo, f.ops, delegationNativeDoor{r: f.r}).
		WithInviteDecisions(f.runner).WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil)
	return f
}

func TestMembershipCreateRejectsLatentNamedHolder(t *testing.T) {
	f := newInviteDecisionFixture(t)
	f.actor = bindingPublicOwner(t, f.r)
	in := inviteRunnerIntent(f, "latent-membership-holder@example.invalid")
	w, err := lifecycleOwner(f.r).Writer(f.r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, w.EmitFGARelationWrite(f.r.ctx, []service.RelationTuple{{
		User: "user:" + string(in.CandidateUserID), Relation: "viewer", Object: "project:" + string(f.project),
	}}))
	require.NoError(t, w.Commit(f.r.ctx))

	f = installMembershipCreateProfile(t, f, "active")
	ctx := declarerCtx(f.r.ctx, f.actor)
	before := inviteAllArtifacts(t, f.r)
	err = f.runner.RunInviteDecision(ctx, in, func(context.Context, userapp.InviteMutationWriter, userapp.PreparedInvite) error {
		t.Error("unconfirmed candidate reached the membership writer")
		return nil
	})
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	require.Equal(t, before, inviteAllArtifacts(t, f.r))
	clean := inviteRunnerIntent(f, in.Email)
	require.NoError(t, f.runner.RunInviteDecision(ctx, clean, func(ctx context.Context, w userapp.InviteMutationWriter, p userapp.PreparedInvite) error {
		return inviteRunnerInsert(ctx, w, p, clean)
	}))
	authorityWaitReleased(t, f.r.runtime)
}
