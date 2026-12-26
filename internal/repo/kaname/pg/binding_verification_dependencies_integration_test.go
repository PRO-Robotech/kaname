// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/stretchr/testify/require"
)

type verificationCaptureInput struct {
	Binding string
	Sources []struct {
		ID     string
		States []string
	}
	Coordinates []struct{ ID string }
}

func (s *verificationSweep) captureInput(t *testing.T) verificationCaptureInput {
	t.Helper()
	require.Len(t, s.captures, 1)
	var input verificationCaptureInput
	require.NoError(t, json.Unmarshal(s.captures[0], &input))
	return input
}

func verificationControl(t *testing.T, f bindingLocalEpochFixture, confirm func()) {
	t.Helper()
	queue, claim := claimVerificationTarget(t, f.r, f.id)
	sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry)
	pause := sweep.pause(t)
	shared, ordinary := f.revisions(t)
	confirm()
	next, nextOrdinary := f.revisions(t)
	require.Equal(t, shared+1, next)
	require.Equal(t, ordinary+1, nextOrdinary)
	require.Equal(t, 1, verificationWitnessCount(t, f.r, shared, next))
	close(pause.resume)
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	verificationFinishClaim(t, f.r, queue, claim)
}

func TestBindingVerificationRefusesIntersectingDependencies(t *testing.T) {
	f := newVerificationOwnerFixture(t)
	f.absent = domain.UserID(ids.NewID(domain.PrefixUser))
	var subject string
	require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, f.id).Scan(&subject))
	additional := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.a, "verify-extra")
	require.NoError(t, insertABSubjectRaw(f.r.ctx, f.r.admin, string(f.id), "user", additional, 1))

	for _, tc := range []struct{ name, sharedID string }{
		{"account only", ""},
		{"principal ID only", subject},
		{"additional subject ID only", additional},
		{"coordinate ID only", f.own},
		{"absent source ID only", string(f.absent)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := f
			f.r = bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(f.r.ctx))
			label := strings.ReplaceAll(strings.ToLower(tc.name), " ", "-")
			if tc.sharedID == string(f.absent) {
				// Role census uses a global fence, including for removal of
				// a prior coordinate whose physical owner no longer exists.
				f.id = groupLifecycleBinding(t, f.r, f.r.a, subject, "verify_absent", domain.Rule{
					Module: "iam", Resources: []string{"group", "role"}, Verbs: []string{"get"},
				})
			}
			control := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.b, "verify-control-"+label)
			userAccount := f.r.b
			if tc.sharedID == "" {
				userAccount = f.r.a
			}
			probe := seedMemberUser(t, f.r.ctx, f.r.admin, userAccount, "verify-probe-"+label)
			if tc.sharedID == string(f.absent) {
				seedVerificationAbsentDependency(t, f)
			}
			verificationControl(t, f, func() { verificationOwnerConfirm(t, f.r, f.r.admin, control) })
			if tc.sharedID == string(f.absent) {
				seedVerificationAbsentDependency(t, f)
				// A newly eligible role keeps the second census on the
				// same global route as the first despite its prior materialization.
				groupLifecycleBinding(t, f.r, f.r.a, subject, "verify_absent_new", domain.Rule{
					Module: "iam", Resources: []string{"role"}, Verbs: []string{"get"},
				})
			}
			group := stageSeedGroups(t, f.r, f.r.a, 1, "verify-"+label)[0]

			queue, claim := claimVerificationTarget(t, f.r, f.id)
			sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry, verificationEntry)
			first := sweep.pause(t)
			input := sweep.captureInput(t)
			require.Equal(t, string(f.id), input.Binding)
			accounts, ok := first.args[1].([]string)
			require.True(t, ok)
			require.NotContains(t, accounts, f.r.b)
			keys := append(slices.Clone(accounts), subject, additional, f.r.a)
			for _, src := range input.Sources {
				keys = append(keys, src.ID)
			}
			for _, coordinate := range input.Coordinates {
				keys = append(keys, coordinate.ID)
			}
			require.NotContains(t, keys, probe)
			if tc.sharedID != "" {
				require.Contains(t, keys, tc.sharedID)
				require.NotContains(t, keys, f.r.b)
			}
			switch tc.name {
			case "additional subject ID only":
				var extra, primary bool
				require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT EXISTS(SELECT FROM kaname.access_binding_subjects
					WHERE binding_id=$1 AND subject_id=$2 AND ordinal>0), subject_id=$2 FROM kaname.access_bindings WHERE id=$1`,
					f.id, additional).Scan(&extra, &primary))
				require.True(t, extra)
				require.False(t, primary)
			case "coordinate ID only":
				require.True(t, slices.ContainsFunc(input.Coordinates, func(c struct{ ID string }) bool { return c.ID == tc.sharedID }))
			case "absent source ID only":
				require.Equal(t, "global", first.args[0])
				var emptySource bool
				for _, src := range input.Sources {
					emptySource = emptySource || (src.ID == tc.sharedID && len(src.States) == 0)
				}
				var absent bool
				require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT NOT EXISTS(SELECT FROM ONLY kaname.users WHERE id=$1)`, tc.sharedID).Scan(&absent))
				require.True(t, absent)
				require.True(t, emptySource, "the actual SQL verifier input retains the empty source key")
			}

			shared, ordinary := f.revisions(t)
			tx, err := f.r.admin.Begin(f.r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			verificationOwnerConfirm(t, f.r, tx, probe)
			witnessID := probe
			if tc.sharedID != "" {
				// Keep the emitted account, revision, transaction and tuple
				// version. Change only the dependency ID in this owner fixture.
				tag, err := tx.Exec(f.r.ctx, `UPDATE ONLY kaname_reconcile.binding_verification_delta SET user_id=$2
					WHERE revision=$1 AND event_xid=pg_current_xact_id() AND account_id=$3`,
					shared+1, tc.sharedID, userAccount)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
				witnessID = tc.sharedID
			}
			var proofs int
			require.NoError(t, tx.QueryRow(f.r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta
				WHERE revision=$1 AND user_id=$2 AND account_id=$3 AND event_xid=pg_current_xact_id()
				AND xmin=mod(event_xid::text::numeric,4294967296)::text::xid`, shared+1, witnessID, userAccount).Scan(&proofs))
			require.Equal(t, 1, proofs)
			require.NoError(t, tx.Commit(f.r.ctx))
			current, currentOrdinary := f.revisions(t)
			require.Equal(t, shared+1, current)
			require.Equal(t, ordinary+1, currentOrdinary)
			require.Equal(t, 1, verificationWitnessCount(t, f.r, shared, current))

			close(first.resume)
			retry := sweep.pause(t)
			verificationAssertUnapplied(t, f.r, claim)
			require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+group))
			close(retry.resume)
			sweep.finish(t, 2, 1, verificationRebase)
			verificationFinishClaim(t, f.r, queue, claim)
			require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+group))
			f.checkGroup(t, f.own, true)
			f.checkGroup(t, f.foreign, false)
			t.Log("shared increase=1 ordinary increase=1 witnesses=1 fresh censuses=1")
		})
	}
}

func seedVerificationAbsentDependency(t *testing.T, f bindingLocalEpochFixture) {
	t.Helper()
	_, err := f.r.admin.Exec(f.r.ctx, `INSERT INTO kaname.access_binding_target_members
		(binding_id,object_type,object_id,verification_status,role_id,rule_fp)
		SELECT b.id,'iam.user',$2,'REJECTED',b.role_id,s.rule_fp
		FROM kaname.access_bindings b JOIN kaname.role_rule_selectors s ON s.role_id=b.role_id
		WHERE b.id=$1 ORDER BY s.rule_fp LIMIT 1 ON CONFLICT DO NOTHING`, f.id, f.absent)
	require.NoError(t, err)
}

func TestBindingVerificationRefusesChangedAuthority(t *testing.T) {
	for _, name := range []string{"incompatible selector", "revoked binding", "unknown writer after confirmation"} {
		t.Run(name, func(t *testing.T) {
			var owner, newGroup string
			var f bindingLocalEpochFixture
			var confirmControl, confirmProbe func()
			if name == "incompatible selector" {
				f = newVerificationOwnerFixture(t)
				newGroup = stageSeedGroups(t, f.r, f.r.a, 1, "verify-extra-group")[0]
				control := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.b, "verify-selector-control")
				probe := seedMemberUser(t, f.r.ctx, f.r.admin, f.r.b, "verify-selector-probe")
				confirmControl = func() { verificationOwnerConfirm(t, f.r, f.r.admin, control) }
				confirmProbe = func() { verificationOwnerConfirm(t, f.r, f.r.admin, probe) }
			} else {
				f = newBindingLocalEpochFixture(t, false, func(r protocolRig) {
					owner = bindingPublicOwner(t, r)
					groupLifecycleBinding(t, r, r.a, owner, "verify_revoke", domain.Rule{
						Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get", "delete"},
					})
					newGroup = stageSeedGroups(t, r, r.a, 1, "verify-extra-group")[0]
				})
				control, peer := verificationPeer(t, f, 200), verificationPeer(t, f, 201)
				confirmControl = func() { confirmVerificationPeer(t, f, control) }
				confirmProbe = func() { confirmVerificationPeer(t, f, peer) }
			}
			verificationControl(t, f, confirmControl)
			var subject string
			require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, f.id).Scan(&subject))
			if name == "incompatible selector" {
				tag, err := f.r.admin.Exec(f.r.ctx, `UPDATE kaname.access_bindings SET
					target=jsonb_build_object('resources',jsonb_build_array(jsonb_build_object('type','iam.group','id',$2::text))),
					target_digest='verification-per-object' WHERE id=$1`, f.id, f.own)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}

			queue, claim := claimVerificationTarget(t, f.r, f.id)
			retryBarrier := verificationEntry
			if name == "revoked binding" {
				retryBarrier = verificationSpool
			}
			sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry, retryBarrier)
			first := sweep.pause(t)
			shared, ordinary := f.revisions(t)
			confirmProbe()
			after, afterOrdinary := f.revisions(t)
			require.Equal(t, shared+1, after)
			require.Equal(t, ordinary+1, afterOrdinary)
			require.Equal(t, 1, verificationWitnessCount(t, f.r, shared, after))
			switch name {
			case "revoked binding":
				verificationRevoke(t, f, owner)
				f.checkGroup(t, f.own, false)
			case "unknown writer after confirmation":
				verificationUnknownBump(t, f.r, f.r.admin)
				unknown, unknownOrdinary := f.revisions(t)
				require.Equal(t, after+1, unknown)
				require.Equal(t, afterOrdinary+1, unknownOrdinary)
				require.Zero(t, verificationWitnessCount(t, f.r, after, unknown))
			}
			close(first.resume)
			retry := sweep.pause(t)
			verificationAssertUnapplied(t, f.r, claim)
			if name == "incompatible selector" {
				require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+newGroup),
					"obsolete materialization stays intact until the new snapshot applies")
			}
			close(retry.resume)
			switch name {
			case "incompatible selector":
				sweep.finish(t, 2, 1, verificationGlobalLock)
				require.Zero(t, sweep.rebases)
				verificationFinishClaim(t, f.r, queue, claim)
				require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+newGroup))
			case "revoked binding":
				sweep.finish(t, 2, 0, verificationRebase)
				verificationAssertUnapplied(t, f.r, claim)
				ack, err := queue.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.True(t, ack, "the new census observed the terminal revocation")
			case "unknown writer after confirmation":
				sweep.finish(t, 2, 1, verificationRebase)
				verificationFinishClaim(t, f.r, queue, claim)
				require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+subject, "v_get", "iam_group:"+newGroup))
			}
			f.checkGroup(t, f.own, name != "revoked binding")
			f.checkGroup(t, f.foreign, false)
		})
	}
}

func verificationRevoke(t *testing.T, f bindingLocalEpochFixture, owner string) {
	t.Helper()
	plans, err := authzmodel.New(f.r.bundle.ModelSource())
	require.NoError(t, err)
	native := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(f.r.runtime, plans), personmarks.New(f.r.runtime))
	ops := operations.NewRepo(f.r.runtime, "kaname")
	revoke := bindingapp.NewRevokeAccessBindingUseCase(f.r.repo, ops).WithRelationStore(native, slog.Default()).
		WithBindingWithdrawal(withdrawalParticipant(t, f.r, nil))
	op, err := revoke.Execute(declarerCtx(f.r.ctx, owner), f.id)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, f.r.ctx, ops, op.ID).Error)
	require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, f.r, f.id).Status)
}
