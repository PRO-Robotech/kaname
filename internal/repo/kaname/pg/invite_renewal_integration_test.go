// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

func seedInviteRenewalTarget(t *testing.T, r protocolRig, email domain.Email, expiry time.Time, inviter string, accounts ...string) domain.UserID {
	t.Helper()
	w, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	candidate := domain.User{
		ID: domain.UserID(ids.NewID(domain.PrefixUser)), Email: email, InviteStatus: domain.InviteStatusPending,
		InvitedBy: domain.UserID(inviter),
	}
	for _, account := range accounts {
		candidate.AccountID = domain.AccountID(account)
		user, _, err := w.UsersW().InsertPending(r.ctx, candidate, expiry)
		require.NoError(t, err)
		require.Equal(t, candidate.ID, user.ID)
		require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{
			User: "account:" + account, Relation: "account", Object: "iam_user:" + string(user.ID),
		}}))
	}
	require.NoError(t, w.Commit(r.ctx))
	return candidate.ID
}

func TestInviteFiniteDeadlineRenewalKeepsHeldArtifacts(t *testing.T) {
	for _, profile := range []string{"prepared", "active", "static_full", "published_full"} {
		t.Run(profile, func(t *testing.T) {
			f := newInviteDecisionFixture(t)
			editor, _ := seedInviteEditor(t, f.r, "invite-renewal-editor", "invite_renewal_editor")
			grantInviteAccountAdmin(t, f)
			grantInviteScopeAdmin(t, f, domain.ScopeAnchor{Type: "project", ID: string(f.project)})
			var now time.Time
			require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT clock_timestamp()`).Scan(&now))
			type testCase struct {
				name       string
				membership bool
				deny       bool
				renew      bool
				optional   bool
				bounded    bool
				email      domain.Email
				user       domain.UserID
				deadline   time.Time
				active     bool
			}
			var cases []testCase
			foreignOnly := []string{f.r.b}
			homePair := []string{f.r.a, f.r.b}
			secondaryPair := []string{f.r.b, f.r.a}
			for _, door := range []string{"invite", "membership"} {
				for _, branch := range []struct {
					name     string
					accounts []string
					deny     bool
					optional bool
					bounded  bool
					detached bool
					ttl      time.Duration
				}{
					{name: "existing_member_denied", accounts: homePair, deny: true, ttl: 10 * time.Minute},
					{name: "foreign_expired_member_denied", accounts: foreignOnly, deny: true, ttl: -time.Minute},
					{name: "foreign_expired_replay_denied", accounts: secondaryPair, deny: true, ttl: -time.Minute},
					{name: "unknown_home_member_denied", accounts: foreignOnly, deny: true, detached: true, ttl: 10 * time.Minute},
					{name: "unknown_home_replay_denied", accounts: secondaryPair, deny: true, detached: true, ttl: 10 * time.Minute},
					{name: "foreign_member_with_project_role_denied", accounts: foreignOnly, deny: true, optional: true, ttl: 10 * time.Minute},
					{name: "existing_member_keeps_deadline", accounts: homePair, ttl: 3 * time.Hour},
					{name: "adds_membership_within_deadline", accounts: foreignOnly, ttl: 3 * time.Hour},
					{name: "adds_and_replays_membership_at_existing_deadline", accounts: foreignOnly, bounded: true, ttl: 10 * time.Minute},
				} {
					expiry := now.Add(branch.ttl)
					email := domain.Email("invite-renewal-" + ids.NewID("tst") + "@example.invalid")
					user := seedInviteRenewalTarget(t, f.r, email, expiry, editor, branch.accounts...)
					if branch.detached {
						// Before activation, seed the nullable home shape left by account deletion.
						tag, err := f.r.admin.Exec(f.r.ctx, `UPDATE kaname.users SET account_id=NULL WHERE id=$1`, user)
						require.NoError(t, err)
						require.EqualValues(t, 1, tag.RowsAffected())
					}
					cases = append(cases, testCase{name: door + "/" + branch.name, membership: door == "membership",
						deny: branch.deny, optional: branch.optional, bounded: branch.bounded,
						email: email, user: user, deadline: expiry})
				}
				for _, initial := range []struct {
					name string
					ttl  time.Duration
				}{
					{"ordinary_expired", -time.Hour},
					{"ordinary_live", 10 * time.Minute},
				} {
					email := domain.Email("invite-renewal-" + ids.NewID("tst") + "@example.invalid")
					expiry := now.Add(initial.ttl)
					user := seedInviteRenewalTarget(t, f.r, email, expiry, editor, f.r.a)
					cases = append(cases, testCase{name: door + "/" + initial.name, membership: door == "membership",
						renew: true, email: email, user: user, deadline: expiry})
				}
				active := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.a, "invite-renewal-accepted-"+door)
				var email domain.Email
				require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT email FROM kaname.users WHERE id=$1`, active).Scan(&email))
				cases = append(cases, testCase{name: door + "/accepted_replay", membership: door == "membership",
					email: email, user: domain.UserID(active), active: true})
			}
			switch profile {
			case "active":
				require.NoError(t, lifecycleOwner(f.r).ActivateAuthorityBundle(f.r.ctx, f.r.bundle))
			case "static_full", "published_full":
				var contract *kanamepg.FullWriterContract
				f.r.repo, contract = fullContractActivate(t, f.r)
				if profile == "published_full" {
					// Publication accepts a matching active identity. Prepare seeded
					// the fixtures earlier, so activate FULL before the handoff.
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
				var err error
				f.runner, err = kanamepg.NewInviteDecisionRunner(f.r.ctx, f.r.repo, f.r.bundle)
				require.NoError(t, err)
				f.uc = userapp.NewInviteUserUseCase(f.r.repo, f.ops, delegationNativeDoor{r: f.r}).
					WithInviteDecisions(f.runner).WithInviteTTL(time.Hour).
					WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil)
			}
			base := context.WithoutCancel(f.r.ctx)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					attempt := f
					attempt.r = bindingFunctionalRequestRig(t, f.r, base)
					if tc.deny {
						requireInviteGrantDenied(t, attempt, tc.email, tc.membership, tc.optional)
						authorityWaitReleased(t, attempt.r.runtime)
						return
					}
					const previousMembershipSQL = `SELECT to_jsonb(m)::text
 FROM kaname.memberships m WHERE user_id=$1 AND account_id=$2 AND state='PENDING'`
					var previousMembership string
					if tc.bounded {
						require.NoError(t, attempt.r.admin.QueryRow(attempt.r.ctx, previousMembershipSQL, tc.user, attempt.r.b).Scan(&previousMembership))
						if !tc.membership {
							// Internal callers still request the extension unless they opt in.
							in := inviteRunnerIntent(attempt, tc.email)
							before := inviteAllArtifacts(t, attempt.r)
							ctx := declarerCtx(attempt.r.ctx, attempt.actor)
							err := attempt.runner.RunInviteDecision(ctx, in, func(ctx context.Context, w userapp.InviteMutationWriter, p userapp.PreparedInvite) error {
								return inviteRunnerInsert(ctx, w, p, in)
							})
							require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
							require.Equal(t, before, inviteAllArtifacts(t, attempt.r))
						}
					}
					complete := profile == "prepared" && tc.renew && tc.deadline.Before(now)
					if tc.renew {
						attempt.actor = editor
					}
					if complete {
						_, err := readInviteRenewalRegistration(t, attempt, tc.email)
						require.ErrorIs(t, err, iamerr.ErrInviteExpired)
					}
					doors := []bool{tc.membership}
					if tc.bounded {
						doors = append(doors, !tc.membership)
					}
					var createdMembership string
					for _, membershipDoor := range doors {
						op := attempt.execute(t, tc.email, membershipDoor, false)
						done := awaitDelegatedOperation(t, attempt.r.ctx, attempt.ops, op.ID)
						require.Nil(t, done.Error)
						if !tc.bounded {
							continue
						}
						var id, row string
						var count int
						require.NoError(t, attempt.r.admin.QueryRow(attempt.r.ctx, `SELECT m.id, to_jsonb(m)::text, count(*) OVER()
 FROM kaname.memberships m WHERE user_id=$1 AND account_id=$2 AND state='PENDING'`, tc.user, attempt.r.a).Scan(&id, &row, &count))
						require.Equal(t, 1, count)
						if createdMembership == "" {
							createdMembership = row
						} else {
							require.Equal(t, createdMembership, row)
						}
						if membershipDoor {
							var result iamv1.Membership
							require.NoError(t, done.Response.UnmarshalTo(&result))
							require.Equal(t, id, result.GetId())
							require.Equal(t, string(tc.user), result.GetUserId())
							require.Equal(t, attempt.r.a, result.GetAccountId())
							require.Equal(t, iamv1.Membership_PENDING, result.GetState())
						} else {
							var result iamv1.User
							require.NoError(t, done.Response.UnmarshalTo(&result))
							require.Equal(t, string(tc.user), result.GetId())
						}
					}
					if tc.bounded {
						var membership string
						require.NoError(t, attempt.r.admin.QueryRow(attempt.r.ctx, previousMembershipSQL, tc.user, attempt.r.b).Scan(&membership))
						require.Equal(t, previousMembership, membership)
					}
					var user string
					var deadline *time.Time
					var state string
					var mail int
					require.NoError(t, attempt.r.admin.QueryRow(attempt.r.ctx, `SELECT u.id,u.invite_expires_at,m.state,
 (SELECT count(*) FROM kaname.invite_mail_outbox WHERE payload->>'user_id'=u.id)
 FROM kaname.users u JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=$2
 WHERE lower(u.email)=lower($1)`, string(tc.email), attempt.r.a).Scan(&user, &deadline, &state, &mail))
					require.Equal(t, string(tc.user), user)
					if tc.active {
						require.Nil(t, deadline)
						require.Equal(t, "ACTIVE", state)
						require.Zero(t, mail)
					} else {
						require.NotNil(t, deadline)
						if tc.renew {
							require.True(t, deadline.After(tc.deadline))
						} else {
							require.True(t, deadline.Equal(tc.deadline))
						}
						require.Equal(t, "PENDING", state)
						require.Equal(t, len(doors), mail)
					}
					if complete {
						registered, err := readInviteRenewalRegistration(t, attempt, tc.email)
						require.NoError(t, err)
						require.True(t, registered.Invited)
						require.Equal(t, tc.user, registered.User.ID)
						inviteActivateRecipient(t, attempt, tc.user, tc.email)
						var identityStatus, memberState string
						require.NoError(t, attempt.r.admin.QueryRow(attempt.r.ctx, `SELECT u.invite_status,m.state
 FROM kaname.users u JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=$2 WHERE u.id=$1`,
							string(tc.user), attempt.r.a).Scan(&identityStatus, &memberState))
						require.Equal(t, "ACTIVE", identityStatus)
						require.Equal(t, "ACTIVE", memberState)
					}
					authorityWaitReleased(t, attempt.r.runtime)
				})
			}
		})
	}
}

func readInviteRenewalRegistration(t *testing.T, f inviteDecisionFixture, email domain.Email) (userapp.MirrorResult, error) {
	t.Helper()
	w, err := lifecycleOwner(f.r).Writer(f.r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	return userapp.RegisterMirrorTx(f.r.ctx, w, userapp.MirrorInput{Email: email})
}

func TestInviteFiniteDeadlineRenewalRejectsStandingSources(t *testing.T) {
	f := newInviteDecisionFixture(t)
	base := context.WithoutCancel(f.r.ctx)
	for _, source := range []string{"direct", "secondary", "revoked-secondary", "group", "materialized", "installation"} {
		t.Run(source, func(t *testing.T) {
			attempt := f
			attempt.r = bindingFunctionalRequestRig(t, f.r, base)
			email := domain.Email("invite-renewal-source-" + ids.NewID("tst") + "@example.invalid")
			inviter := attempt.actor
			if source == "installation" {
				inviter = ""
			}
			user := seedInviteRenewalTarget(t, attempt.r, email, time.Now().Add(-time.Hour), inviter, f.r.a)
			if source != "installation" {
				seedInviteRenewalSource(t, attempt, user, source)
			}
			for _, membership := range []bool{false, true} {
				requireInviteGrantDenied(t, attempt, email, membership, false)
			}
			authorityWaitReleased(t, attempt.r.runtime)
		})
	}
}

func seedInviteRenewalSource(t *testing.T, f inviteDecisionFixture, user domain.UserID, source string) {
	t.Helper()
	primary := f.actor
	if source == "revoked-secondary" {
		primary = bindingPublicOwner(t, f.r)
	}
	w, err := lifecycleOwner(f.r).Writer(f.r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	subject := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(user)}
	switch source {
	case "direct", "secondary", "revoked-secondary":
		carriers := []domain.Subject{subject}
		if source != "direct" {
			carriers = []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(primary)}, subject}
		}
		binding, err := bindingset.Insert(f.r.ctx, w.AccessBindingsW(), domain.AccessBinding{
			ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: f.role,
			SubjectType: carriers[0].Type, SubjectID: carriers[0].ID, Subjects: carriers,
			ResourceType: "project", ResourceID: string(f.project), Scope: domain.ScopeProject,
			Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
		})
		require.NoError(t, err)
		if source == "revoked-secondary" {
			revoked, err := w.AccessBindingsW().RevokeGuarded(f.r.ctx, binding.ID, domain.UserID(f.actor))
			require.NoError(t, err)
			require.Equal(t, domain.AccessBindingStatusRevoked, revoked.Status)
		}
	case "group":
		group, err := w.GroupsW().Insert(f.r.ctx, domain.Group{
			ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(f.r.a), Name: "renewal-group",
		})
		require.NoError(t, err)
		require.NoError(t, w.GroupsW().AddMember(f.r.ctx, domain.GroupMember{
			GroupID: group.ID, MemberType: subject.Type, MemberID: subject.ID,
		}))
	case "materialized":
		require.NoError(t, w.EmitFGARelationWrite(f.r.ctx, []service.RelationTuple{{
			User: "user:" + string(user), Relation: "viewer", Object: "project:" + string(f.project),
		}}))
	default:
		t.Fatalf("unexpected renewal source %q", source)
	}
	require.NoError(t, w.Commit(f.r.ctx))
}
