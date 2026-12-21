// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccountSuspensionResourceRegistration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	t.Run("waiting writer rechecks the target and another account can commit", func(t *testing.T) {
		const first, second = "suspended-waiter", "live-sibling"
		f := setupResourcePublicFixture(t, 2, [2][]string{{first, "before-suspension"}, {second, "live-after"}}, true)
		resourcePublicRequireNoError(t, f.uc.Register(f.ctx, f.request(0, "before-suspension", time.Now().UTC())))
		f.native(t, 0, "before-suspension", true)
		originalB := time.Now().UTC().Truncate(time.Microsecond)
		resourcePublicRequireNoError(t, f.uc.Register(f.ctx, f.request(1, second, originalB)))
		id := f.r.bundle.Identity()
		account := f.scenes[0].Account
		held := resourcePublicHold(t, f.r, `SELECT kaname.authority_protocol_enter_typed_v2(
   'accounts',ARRAY[$1::text],jsonb_build_array(jsonb_build_object('kind','account','id',$1::text)),
   'resource',$2,$3,$4,'participant')`, account, id.ModelID, id.CatalogID, id.ProjectorVersion)
		tag, err := held.Exec(f.ctx, `UPDATE kaname.authority_account_access_state SET suspended=true,revision=revision+1
    WHERE account_id=$1 AND NOT suspended`, account)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		pending := resourcePublicStart(t, f.ctx, func(ctx context.Context) error { return f.uc.Register(ctx, f.request(0, first, time.Now().UTC())) })
		blocker := held.Conn().PgConn().PID()
		pid := resourcePublicWaitBlocked(t, f.r, blocker, f.r.role, "authority_resource_enter_v2")
		versionB := originalB.Add(time.Second)
		update := resourcePublicStart(t, f.ctx, func(ctx context.Context) error { return f.uc.Register(ctx, f.request(1, second, versionB)) })
		// Existing signed source transitions hold a shared population latch.
		// Wait for PostgreSQL evidence or an already completed independent B.
		require.Eventually(t, func() bool {
			select {
			case <-update.done:
				return true
			default:
			}
			var waiting bool
			err := f.r.admin.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM pg_locks l WHERE l.relation='kaname.authority_producer_population_latch'::regclass
    AND NOT l.granted AND l.pid<>$1::int AND $2::int=ANY(pg_blocking_pids(l.pid)))`, pid, blocker).Scan(&waiting)
			return err == nil && waiting
		}, 4*time.Second, 10*time.Millisecond)
		resourcePublicBlockedBy(t, f.r, pid, blocker)
		require.NoError(t, held.Commit(f.ctx))
		resourcePublicRequireNoError(t, resourcePublicAwait(t, update))
		var persisted time.Time
		require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT source_version FROM kaname.resource_mirror WHERE object_id=$1`, second).Scan(&persisted))
		require.True(t, versionB.Equal(persisted))
		err = resourcePublicAwait(t, pending)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		f.native(t, 0, first, false)
		f.native(t, 1, second, true)
		resourcePublicRequireNoError(t, f.uc.Register(f.ctx, f.request(1, "live-after", time.Now().UTC())))
		f.native(t, 1, "live-after", true)
		var present bool
		require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM kaname.resource_mirror WHERE object_id=$1)`, first).Scan(&present))
		require.False(t, present)
		authorityWaitReleased(t, f.r.runtime)
	})
	t.Run("child commits before the pending suspension", func(t *testing.T) {
		r, runner, _, scene, principal := childRuntimeModuleFixture(t)
		ctx := operations.WithPrincipal(r.ctx, principal)
		input := kaname.UserChildRegistrationInput{ResourceType: "childstage.child", ResourceID: "container-one/first-writer"}
		held := resourcePublicHold(t, r, `LOCK TABLE ONLY kaname.authority_child_parent_state IN SHARE MODE`)
		var created time.Time
		earlier := resourcePublicStart(t, ctx, func(ctx context.Context) error {
			var err error
			created, err = runner.RunUserChildRegistration(ctx, input, principal)
			return err
		})
		writer := resourcePublicWaitBlocked(t, r, held.Conn().PgConn().PID(), r.role, "authority_resource_prewait_v2")
		id := r.bundle.Identity()
		later := resourcePublicStart(t, r.ctx, func(ctx context.Context) error {
			tx, err := r.admin.Begin(ctx)
			if err != nil {
				return err
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, `SELECT kaname.authority_protocol_enter_typed_v3(
   'accounts',ARRAY[$1::text],jsonb_build_array(jsonb_build_object('kind','account','id',$1::text)),
   'resource',$2,$3,$4,'participant')`, scene.Account, id.ModelID, id.CatalogID, id.ProjectorVersion); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=true,revision=revision+1
    WHERE account_id=$1 AND NOT suspended`, scene.Account); err != nil {
				return err
			}
			return tx.Commit(ctx)
		})
		resourcePublicWaitBlocked(t, r, writer, "", "authority_protocol_enter_typed_v3")
		require.NoError(t, held.Rollback(r.ctx))
		require.NoError(t, resourcePublicAwait(t, earlier))
		require.False(t, created.IsZero())
		require.NoError(t, resourcePublicAwait(t, later))
		before := childParentCloseSnapshot(t, r)
		hidden, err := runner.RunUserChildRegistration(ctx, input, principal)
		require.ErrorIs(t, err, domain.ErrUserChildRegistrationRefused)
		require.True(t, hidden.IsZero())
		require.JSONEq(t, string(before), string(childParentCloseSnapshot(t, r)))
		setSuspensionFixture(t, r, scene.Account, false, 1)
		replay, err := runner.RunUserChildRegistration(ctx, input, principal)
		require.NoError(t, err)
		require.True(t, created.Equal(replay))
	})
	t.Run("protected registration", func(t *testing.T) {
		f := newProtectedRunnerFixture(t, true)
		require.NotEqual(t, f.r.b, f.scene.Account)
		beforeInput := f.input.Snapshot()
		beforeInput.Mirror.ObjectID += "-before"
		beforeInput.Tuple.Object = "vpc_network:" + beforeInput.Mirror.ObjectID
		beforeResult, err := f.runner.RunResourceDecision(f.ctx, beforeInput)
		require.NoError(t, err)
		require.True(t, beforeResult.Changed)
		assertProtectedRunnerWrites(t, f.r, f.scene, beforeInput, f.actorRef)
		setSuspensionFixture(t, f.r, f.scene.Account, true, 0)
		before := childParentCloseSnapshot(t, f.r)
		result, err := f.runner.RunResourceDecision(f.ctx, f.input)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		require.Zero(t, result)
		require.JSONEq(t, string(before), string(childParentCloseSnapshot(t, f.r)))
		setSuspensionFixture(t, f.r, f.scene.Account, false, 1)
		setSuspensionFixture(t, f.r, f.r.b, true, 0)
		result, err = f.runner.RunResourceDecision(f.ctx, f.input)
		require.NoError(t, err)
		require.True(t, result.Changed)
		assertProtectedRunnerWrites(t, f.r, f.scene, f.input, f.actorRef)
	})
	t.Run("child creation replay and parent closure", func(t *testing.T) {
		r, runner, moduleCtx, scene, principal := childRuntimeModuleFixture(t)
		ctx := operations.WithPrincipal(r.ctx, principal)
		input := childParentCloseCurrentInput(t, r)
		child := kaname.UserChildRegistrationInput{ResourceType: "childstage.child", ResourceID: "container-one/suspension"}
		control := child
		control.ResourceID = "container-one/before-suspension"
		initial, err := runner.RunUserChildRegistration(ctx, control, principal)
		require.NoError(t, err)
		require.False(t, initial.IsZero())
		remove := kaname.ResourceDecisionIntent{Action: kaname.ResourceDecisionUnregister,
			Tuple:  outboxtypes.RelationTuple{User: "project:" + scene.Project, Relation: "project", Object: "childstage_container:container-one"},
			Mirror: outboxtypes.ResourceMirrorRow{ObjectType: "childstage_container", ObjectID: "container-one", SourceVersion: input.SourceVersion.Add(-time.Microsecond)}}
		stale, err := runner.RunResourceDecision(moduleCtx, remove)
		require.NoError(t, err)
		require.False(t, stale.Changed)
		reject := func() {
			t.Helper()
			before := childParentCloseSnapshot(t, r)
			version, err := runner.RunUserChildRegistration(ctx, child, principal)
			require.ErrorIs(t, err, domain.ErrUserChildRegistrationRefused)
			require.True(t, version.IsZero())
			at, err := runner.RunChildParentClose(moduleCtx, input)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
			require.True(t, at.IsZero())
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&remove.Mirror.SourceVersion))
			result, err := runner.RunResourceDecision(moduleCtx, remove)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
			require.Zero(t, result)
			require.JSONEq(t, string(before), string(childParentCloseSnapshot(t, r)))
		}
		setSuspensionFixture(t, r, scene.Account, true, 0)
		reject()
		setSuspensionFixture(t, r, scene.Account, false, 1)
		created, err := runner.RunUserChildRegistration(ctx, child, principal)
		require.NoError(t, err)
		require.False(t, created.IsZero())
		setSuspensionFixture(t, r, scene.Account, true, 2)
		reject()
		setSuspensionFixture(t, r, scene.Account, false, 3)
		replay, err := runner.RunUserChildRegistration(ctx, child, principal)
		require.NoError(t, err)
		require.True(t, created.Equal(replay))
		at, err := runner.RunChildParentClose(moduleCtx, input)
		require.NoError(t, err)
		require.False(t, at.IsZero())
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&remove.Mirror.SourceVersion))
		result, err := runner.RunResourceDecision(moduleCtx, remove)
		require.NoError(t, err)
		require.True(t, result.Changed)
	})
}
