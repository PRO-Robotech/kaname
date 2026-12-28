// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"slices"
	"testing"
	"time"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func testProjectBirthDependencyMutations(t *testing.T) {
	t.Helper()
	for _, mutation := range []string{"binding_metadata", "group_metadata", "group_membership", "creator_email_change"} {
		run := func(t *testing.T, changed bool) {
			var target bindingPublicationTarget
			var creator, owner, groupMember string
			var groupID domain.GroupID
			w, seat := projectBirthFixture(t, func(r protocolRig) {
				resources := []string{"project"}
				if mutation == "group_metadata" {
					resources = append(resources, "group")
				}
				target = seedBindingPublicationTarget(t, r, r.a, "birth_dependency", resources...)
				creator, _ = kac127SeedUserAndAccount(t, r.ctx, r.admin, "birthdep")
				owner = bindingPublicOwner(t, r)
				switch mutation {
				case "binding_metadata":
					seedBindingUpdateMethod(t, r, owner, target.binding)
				case "group_metadata", "group_membership":
					groupID = seedGroup(t, r.ctx, lifecycleOwner(r), domain.AccountID(r.a), "birth-dependency-group").ID
				}
				if mutation == "group_membership" {
					groupMember = seedMemberUser(t, r.ctx, r.admin, r.a, "birth-dependency-member")
					seedMembership(t, r.ctx, r.admin, domain.UserID(groupMember), domain.AccountID(r.a), "ACTIVE")
					_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, groupMember)
					require.NoError(t, err)
					require.NoError(t, insertABSubjectRaw(r.ctx, r.admin, string(target.binding), "group", string(groupID), 1))
				}
			})
			r := w.r
			engine := bindingStageEngine(t, r, nil)
			require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
			groupSubject := domain.Subject{Type: domain.SubjectTypeGroup, ID: domain.SubjectID(groupID)}
			own := "project:" + string(target.project)
			groupUserset := "group:" + string(groupID) + "#member"
			attempts := 1
			if changed && mutation != "group_membership" {
				attempts = 2
			}
			if mutation == "group_membership" {
				// The project ledger contains a userset. Membership is resolved by
				// the reader, so editing it leaves this census unchanged.
				require.Contains(t, bindingRow(t, r, target.binding).Subjects, groupSubject)
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", own))
				membershipCounts(t, r, string(groupID), "user:"+groupMember, 0)
				allowed, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+groupMember, "v_get", own)
				require.NoError(t, err)
				require.False(t, allowed)
			}

			queue, claim := claimVerificationTarget(t, r, target.binding)
			claim.Observation = &seed.BindingObservation{}
			sweep := startProjectAccountCreateSweep(t, r, claim, attempts, false)
			first := sweep.pause(t)
			require.Equal(t, "global", first.args[0])
			require.Equal(t, 1, sweep.censuses)
			input := sweep.captureInput(t)
			require.Equal(t, string(target.binding), input.Binding)
			if mutation == "group_metadata" {
				require.True(t, slices.ContainsFunc(input.Coordinates, func(c struct{ ID string }) bool {
					return c.ID == string(groupID)
				}), "the group is a coordinate in the captured project sweep")
			}
			project := createProjectBirthAccount(t, w, seat, creator).GetDefaultProjectId()
			foreign := "project:" + project
			before := readProjectAccountCreateEpochs(t, r)
			if changed {
				switch mutation {
				case "binding_metadata":
					updateProjectBirthBinding(t, w, owner, target.binding)
				case "group_metadata":
					updateProjectBirthGroup(t, w, owner, groupID)
				case "group_membership":
					// The same creation has committed on both sides of this
					// comparison. Only the reader's group membership changes.
					if !t.Run("before_membership", func(t *testing.T) {
						membershipCounts(t, r, string(groupID), "user:"+groupMember, 0)
						require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", own))
						require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", foreign))
						for _, object := range []string{own, foreign} {
							allowed, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+groupMember, "v_get", object)
							require.NoError(t, err)
							require.False(t, allowed)
						}
						verificationAssertUnapplied(t, r, claim)
					}) {
						return
					}
					addProjectBirthGroupMember(t, w, owner, groupID, groupMember)
				case "creator_email_change":
					changeProjectBirthCreatorEmail(t, r, seat, domain.UserID(creator))
				}
			}
			after := readProjectAccountCreateEpochs(t, r)
			require.Equal(t, before.count, after.count)
			if !changed {
				require.Equal(t, before, after)
			} else if mutation == "group_membership" {
				require.Equal(t, before, after)
				for _, object := range []string{own, foreign} {
					allowed, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+groupMember, "v_get", object)
					require.NoError(t, err)
					require.Equal(t, object == own, allowed)
				}
				checkVerificationAccess(t, r, groupMember, "v_get", own, foreign)
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", own))
				require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", foreign))
			} else {
				require.Greater(t, after.sum, before.sum)
			}
			verificationAssertUnapplied(t, r, claim)
			checkProjectBirthDecision(t, r, target, project, 0)
			close(first.resume)
			if !changed {
				finishProjectBirthContinuation(t, r, target, project, queue, claim, sweep)
				return
			}

			completedGeneration := claim.Generation
			if mutation == "group_membership" {
				sweep.finish(t, 1, 1, "")
				require.Equal(t, 1, sweep.rebases)
				verificationFinishClaim(t, r, queue, claim)
				checkProjectBirthDecision(t, r, target, project, 0)
				checkVerificationAccess(t, r, groupMember, "v_get", own, foreign)

				follow, err := claimDeltaTarget(t, r, queue, target.binding, time.Minute)
				require.NoError(t, err)
				require.Equal(t, target.binding, follow.ID)
				require.Equal(t, claim.Generation+1, follow.Generation)
				require.NotEqual(t, claim.Token, follow.Token)
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, follow), follow.ID))
				verificationFinishClaim(t, r, queue, follow)
				completedGeneration = follow.Generation
				checkVerificationAccess(t, r, groupMember, "v_get", own, foreign)
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", own))
				require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, groupUserset, "v_get", foreign))
			} else {
				retry := sweep.pause(t)
				require.Equal(t, "global", retry.args[0])
				require.Equal(t, 2, sweep.censuses)
				verificationAssertUnapplied(t, r, claim)
				checkProjectBirthDecision(t, r, target, project, 0)
				close(retry.resume)
				sweep.finish(t, 2, 1, inviteRebaseCall)
				verificationFinishClaim(t, r, queue, claim)
			}
			checkProjectBirthDecision(t, r, target, project, 1)
			require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
			checkProjectBirthDecision(t, r, target, project, 1)

			var requested, completed int64
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,completed FROM kaname.binding_reconcile_work
				WHERE binding_id=$1`, target.binding).Scan(&requested, &completed))
			require.Equal(t, completedGeneration, requested)
			require.Equal(t, completedGeneration, completed)
		}
		t.Run(mutation, func(t *testing.T) {
			run(t, true)
			if mutation != "group_membership" {
				t.Run("unchanged", func(t *testing.T) { run(t, false) })
			}
		})
	}
}

func updateProjectBirthBinding(t *testing.T, w sevenCRUDPublicWorld, actor string, id domain.AccessBindingID) {
	t.Helper()
	r := w.r
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, w.ops).WithBindingDecisions(writers)
	handler := bindingapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithUpdate(update)
	op, err := handler.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateAccessBindingRequest{
		AccessBindingId: string(id),
		UpdateMask:      &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
		Labels:          map[string]string{"phase": "after-birth"},
	})
	require.NoError(t, err)
	require.Nil(t, sevenCRUDOwnOperation(t, w, op.GetId()).Error)
	require.Equal(t, domain.LabelVal("after-birth"), bindingRow(t, r, id).Labels["phase"])
}

func updateProjectBirthGroup(t *testing.T, w sevenCRUDPublicWorld, actor string, groupID domain.GroupID) {
	t.Helper()
	r := w.r
	const description = "changed after the project sweep captured the group"
	update := groupapp.NewUpdateGroupUseCase(r.repo, w.ops).WithLifecycleWriter(membershipParticipant(t, r))
	handler := groupapp.NewHandler(nil, update, nil, nil, nil, nil, nil, nil)
	op, err := handler.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateGroupRequest{
		GroupId:     string(groupID),
		Description: description,
		UpdateMask:  &fieldmaskpb.FieldMask{Paths: []string{"description"}},
	})
	require.NoError(t, err)
	require.Nil(t, sevenCRUDOwnOperation(t, w, op.GetId()).Error)
	var stored string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT description FROM ONLY kaname.groups WHERE id=$1`, groupID).Scan(&stored))
	require.Equal(t, description, stored)
}

func addProjectBirthGroupMember(t *testing.T, w sevenCRUDPublicWorld, actor string, groupID domain.GroupID, user string) {
	t.Helper()
	r := w.r
	add := groupapp.NewAddMemberUseCase(r.repo, w.ops).
		WithGrantAuthority(bindingapp.NewScopeGrantAuthority(r.repo, nil)).
		WithMembershipWriter(membershipParticipant(t, r))
	handler := groupapp.NewHandler(nil, nil, nil, nil, nil, add, nil, nil)
	op, err := handler.AddMember(declarerCtx(r.ctx, actor), &iamv1.AddGroupMemberRequest{
		GroupId:    string(groupID),
		MemberType: string(domain.SubjectTypeUser),
		MemberId:   user,
	})
	require.NoError(t, err)
	require.Nil(t, sevenCRUDOwnOperation(t, w, op.GetId()).Error)
	membershipCounts(t, r, string(groupID), "user:"+user, 1)
}

func changeProjectBirthCreatorEmail(t *testing.T, r protocolRig, seat *kanamepg.Repository, creator domain.UserID) {
	t.Helper()
	const newEmail domain.Email = "project-birth-creator-changed@example.invalid"
	store := personalBootstrapRegistrationStore(t, r, seat)
	var previous domain.Email
	require.NoError(t, store.RunEmailChangeWrite(r.ctx, creator, func(ctx context.Context, writer *kanamepg.RegistrationWriter) error {
		var err error
		previous, err = writer.ChangeEmail(ctx, creator, newEmail)
		if err != nil {
			return err
		}
		marked, err := writer.MarkEmailVerified(ctx, creator, newEmail, time.Now().UTC())
		if err == nil {
			require.True(t, marked)
		}
		return err
	}))
	require.NotEmpty(t, previous)
	require.NotEqual(t, newEmail, previous)
	var stored domain.Email
	var verified bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT email, email_verified_at IS NOT NULL FROM ONLY kaname.users WHERE id=$1`, creator).Scan(&stored, &verified))
	require.Equal(t, newEmail, stored)
	require.True(t, verified)
}
