// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func verificationPeer(t *testing.T, f bindingLocalEpochFixture, i int) humansession.ConfirmVerificationInput {
	t.Helper()
	registrar, _, _ := admissionRegistrar(t, f.r, regStore{inner: f.store})
	out, err := registrar.Execute(f.r.ctx, registration.Input{Email: fmt.Sprintf("verify-peer-%d@example.invalid", i), Password: "correct-horse-battery-staple-9"})
	require.NoError(t, err)
	require.False(t, out.View.EmailVerified)
	return humansession.ConfirmVerificationInput{Bearer: out.Bearer, Code: admissionLetter(t, f.r, out.View.User.ID, "mail.verification.send")}
}

func confirmVerificationPeer(t *testing.T, f bindingLocalEpochFixture, input humansession.ConfirmVerificationInput) {
	t.Helper()
	verify, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{RequirePreparedWrite: true,
		Store: admissionVerificationStore{kanamepg.NewHumanSessionRepo(f.r.runtime), f.store}, Pace: admissionPace()})
	require.NoError(t, err)
	out, err := verify.Execute(f.r.ctx, input)
	require.NoError(t, err)
	require.True(t, out.View.EmailVerified)
}

// Use the same writer and verification barriers on the last strict schema
// and on every scoped route. Query traces distinguish local and global plans.
func TestBindingIndependentEmailVerificationDuringSweep(t *testing.T) {
	for _, route := range []string{"previous", "local", "global", "project"} {
		t.Run(route, func(t *testing.T) { verifyIndependentConfirmation(t, route) })
	}
}

func verifyIndependentConfirmation(t *testing.T, route string) {
	var stages []migrationStage
	var target domain.AccessBindingID
	var relation, own, foreign string
	steps := 1
	if route == "previous" {
		stage, _ := historicalMigrationStage(t, "_user_unblock_effect_reservation.sql")
		stages, steps = []migrationStage{stage}, 3
	}
	f := bindingLocalEpochFixtureAt(t, stages, false, func(r protocolRig) {
		switch route {
		case "project":
			first := seedBindingPublicationTarget(t, r, r.a, "vfaa", "project")
			second := seedBindingPublicationTarget(t, r, r.b, "vfbb", "project")
			target = first.binding
			relation, own, foreign = "v_get", "project:"+string(first.project), "project:"+string(second.project)
		case "global":
			first := seedMemberUser(t, r.ctx, r.admin, r.a, "vrole-a")
			second := seedMemberUser(t, r.ctx, r.admin, r.b, "vrole-b")
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{first, second})
			require.NoError(t, err)
			rule := domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"update"}}
			target = groupLifecycleBinding(t, r, r.a, first, "vrole_first", rule)
			other := groupLifecycleBinding(t, r, r.b, second, "vrole_second", rule)
			relation = "v_update"
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT 'iam_role:'||a.role_id,'iam_role:'||b.role_id
                FROM kaname.access_bindings a CROSS JOIN kaname.access_bindings b WHERE a.id=$1 AND b.id=$2`, target, other).Scan(&own, &foreign))
		}
	})
	if target != "" {
		f.id = target
	}
	queue, claim := f.claim(t)
	others := make([]humansession.ConfirmVerificationInput, steps)
	for i := range others {
		others[i] = verificationPeer(t, f, i)
	}
	sweep := startVerificationSweep(t, f.r, claim, false, slices.Repeat([]string{verificationEntry}, steps)...)
	shared, ordinary := f.revisions(t)
	for i := range steps {
		q := sweep.pause(t)
		if target == "" {
			require.Equal(t, "accounts", q.args[0])
		} else {
			require.Equal(t, "global", q.args[0])
		}
		confirmVerificationPeer(t, f, others[i])
		next, normal := f.revisions(t)
		require.Equal(t, shared+1, next)
		require.Equal(t, ordinary+1, normal)
		shared, ordinary = next, normal
		verificationAssertUnapplied(t, f.r, claim)
		if route != "previous" {
			var exact bool
			require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT count(*)=1 FROM ONLY kaname_reconcile.binding_verification_delta d
                JOIN ONLY kaname.users u ON u.id=d.user_id AND u.account_id=d.account_id
                JOIN ONLY kaname.authority_binding_epoch e ON e.scope='' AND d.generation=e.generation AND d.revision=e.revision
                WHERE u.email_verified_at IS NOT NULL AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
                  AND d.account_id NOT IN ($1,$2)`, f.r.a, f.r.b).Scan(&exact))
			require.True(t, exact)
		}
		close(q.resume)
	}
	if route == "previous" {
		select {
		case <-sweep.done:
		case <-sweep.ctx.Done():
			t.Fatal(sweep.ctx.Err())
		}
		require.ErrorContains(t, sweep.err, "binding stage retry exhausted")
		require.ErrorContains(t, sweep.err, "binding stage changed (SQLSTATE 40001)")
		require.Equal(t, "rebase_publication_v1", seed.BindingConflictStageName(sweep.err))
		require.Len(t, sweep.conflicts, 3)
		require.Equal(t, 3, sweep.censuses)
		require.Zero(t, sweep.applies)
		verificationAssertUnapplied(t, f.r, claim)
		require.Zero(t, stageCount(t, f.r, f.id))
		return
	}
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	if route == "local" {
		require.Equal(t, 1, sweep.localLocks)
		require.Zero(t, sweep.globalLocks)
		require.Equal(t, 1, stageCount(t, f.r, f.id))
		f.checkGroup(t, f.own, true)
		f.checkGroup(t, f.foreign, false)
	} else {
		require.Zero(t, sweep.localLocks)
		require.Positive(t, sweep.globalLocks)
		var user string
		require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, f.id).Scan(&user))
		require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+user, relation, own))
		require.False(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+user, relation, foreign))
		checkVerificationAccess(t, f.r, user, relation, own, foreign)
	}
	verificationFinishClaim(t, f.r, queue, claim)
}

func checkVerificationAccess(t *testing.T, r protocolRig, user, relation, own, foreign string) (bool, bool) {
	t.Helper()
	tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var at time.Time
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&at))
	asker := relverdict.NewSemanticTransactionAsker(tx, r.bundle, at)
	require.NotEqual(t, own, foreign)
	var decisions [2]bool
	for i, object := range []string{own, foreign} {
		kind, id, ok := strings.Cut(object, ":")
		require.True(t, ok)
		allowed, err := asker.Allowed(r.ctx, "user:"+user, kind, id, relation, nil)
		require.NoError(t, err)
		require.Equal(t, object == own, allowed)
		decisions[i] = allowed
	}
	require.NoError(t, tx.Rollback(r.ctx))
	return decisions[0], decisions[1]
}
