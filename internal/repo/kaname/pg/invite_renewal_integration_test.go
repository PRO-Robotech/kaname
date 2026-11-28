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
			var now time.Time
			require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT clock_timestamp()`).Scan(&now))
			type testCase struct {
				name       string
				membership bool
				deny       bool
				renew      bool
				email      domain.Email
				user       domain.UserID
				deadline   time.Time
				active     bool
			}
			var cases []testCase
			for _, door := range []string{"invite", "membership"} {
				for _, branch := range []struct {
					name          string
					alreadyMember bool
					deny          bool
				}{
					{"existing_member_denied", true, true},
					{"foreign_member_denied", false, true},
					{"existing_member_keeps_deadline", true, false},
					{"adds_membership_within_deadline", false, false},
				} {
					expiry := now.Add(3 * time.Hour)
					if branch.deny {
						expiry = now.Add(10 * time.Minute)
					}
					accounts := []string{f.r.b}
					if branch.alreadyMember {
						accounts = []string{f.r.a, f.r.b}
					}
					email := domain.Email("invite-renewal-" + ids.NewID("tst") + "@example.invalid")
					user := seedInviteRenewalTarget(t, f.r, email, expiry, editor, accounts...)
					cases = append(cases, testCase{name: door + "/" + branch.name, membership: door == "membership",
						deny: branch.deny, email: email, user: user, deadline: expiry})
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
						requireInviteGrantDenied(t, attempt, tc.email, tc.membership, false)
						authorityWaitReleased(t, attempt.r.runtime)
						return
					}
					complete := profile == "prepared" && tc.renew && tc.deadline.Before(now)
					if tc.renew {
						attempt.actor = editor
					}
					if complete {
						_, err := readInviteRenewalRegistration(t, attempt, tc.email)
						require.ErrorIs(t, err, iamerr.ErrInviteExpired)
					}
					op := attempt.execute(t, tc.email, tc.membership, false)
					require.Nil(t, awaitDelegatedOperation(t, attempt.r.ctx, attempt.ops, op.ID).Error)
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
						require.Equal(t, 1, mail)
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
