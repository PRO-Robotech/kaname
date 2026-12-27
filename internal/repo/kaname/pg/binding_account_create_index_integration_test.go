// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestBindingAccountCreateIndexDriftAtEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	// Exercise the live catalog in a fresh clone of the fully migrated
	// template. RoundTrip separately installs and rolls back the exact DDL.
	r := writerProtocolRig(t)
	base := context.WithoutCancel(r.ctx)
	var postgresMajor int
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT current_setting('server_version_num')::int / 10000").Scan(&postgresMajor))
	require.Equal(t, 16, postgresMajor)
	bindingAccountCreateCatalog(t, r, true)

	cases := []struct {
		name, schema, index string
		replacement         string
		target              bindingPublicationTarget
	}{
		{name: "journal", schema: "kaname_reconcile", index: "binding_account_create_delta_xid"},
		{name: "pointer", schema: "kaname", index: "binding_account_create_pointer_subject"},
		{name: "mirror", schema: "kaname", index: "binding_account_create_mirror_parent"},
		{name: "collation", schema: "kaname", index: "binding_account_create_pointer_subject",
			replacement: ` ON kaname.resource_registration_pointer(subject COLLATE "C")`},
		{name: "opclass", schema: "kaname", index: "binding_account_create_mirror_parent",
			replacement: ` ON kaname.resource_mirror(parent_account_id text_pattern_ops)`},
	}
	for i := range cases {
		cases[i].target = seedBindingPublicationTarget(t, r, r.a, "create_index_"+cases[i].name, "project")
	}
	r.repo, _ = fullContractActivate(t, r)

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			target := tc.target
			user, object := "user:"+target.user, "project:"+string(target.project)
			foreign := "project:" + string(cases[(i+1)%len(cases)].target.project)
			queue, claim := claimVerificationTarget(t, r, target.binding)
			hadTuple := ledgerHasTuple(t, r.ctx, r.runtime, target.binding, user, "v_get", object)

			const hiddenName = "binding_test_hidden_lookup_index"
			index := pgx.Identifier{tc.schema, tc.index}.Sanitize()
			hidden := pgx.Identifier{tc.schema, hiddenName}.Sanitize()
			restore := "ALTER INDEX IF EXISTS " + hidden + " RENAME TO " + pgx.Identifier{tc.index}.Sanitize()
			restored := false
			t.Cleanup(func() {
				if restored {
					return
				}
				ctx, cancel := context.WithTimeout(base, 5*time.Second)
				defer cancel()
				_, err := r.admin.Exec(ctx, restore)
				require.NoError(t, err)
			})

			trace := &bindingAccountCreateMigrationTrace{
				bindingDeltaRollbackTrace: bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, verificationEntry)},
			}
			engine := bindingAccountDeltaFullEngine(t, r, trace)
			ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
			done := make(chan struct{})
			var sweepErr error
			go func() {
				defer close(done)
				sweepErr = engine.SweepBinding(ctx, claim.ID)
			}()
			t.Cleanup(func() {
				cancel()
				<-done
			})

			select {
			case <-trace.reached:
			case <-done:
				t.Fatalf("the sweep ended before the index drift barrier: %v", sweepErr)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			stageAssertBeforeEntry(t, r, trace.stageQueryBarrier)
			require.EqualValues(t, 1, trace.censuses.Load())
			before := bindingVerificationPreserved(t, r, claim)
			change := "ALTER INDEX " + index + " RENAME TO " + pgx.Identifier{hiddenName}.Sanitize()
			if tc.replacement != "" {
				// Execute both statements as one implicit transaction. Cleanup
				// may remove the replacement only after that transaction commits.
				change += "; CREATE INDEX " + pgx.Identifier{tc.index}.Sanitize() + tc.replacement
			}
			_, err := r.admin.Exec(r.ctx, change)
			require.NoError(t, err)
			if tc.replacement != "" {
				restore = "DROP INDEX IF EXISTS " + index + "; " + restore
			}
			var drifted bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure($1) IS NOT NULL
				AND (to_regclass($2) IS NOT NULL)=$4::boolean AND to_regclass($3) IS NOT NULL`,
				bindingInviteConfirmationVerifier, index, hidden, tc.replacement != "").Scan(&drifted))
			require.True(t, drifted, "v4 must remain installed across the index change")
			close(trace.release)

			stageWait(t, r, done)
			pgErr := bindingVerificationSQLState(t, sweepErr, "42501")
			require.Equal(t, "account creation verifier requires complete lookup indexes", pgErr.Message)
			require.Equal(t, []string{"v4"}, trace.verifiers)
			require.EqualValues(t, 1, trace.censuses.Load())
			require.Zero(t, trace.prepares.Load())
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
			require.Equal(t, hadTuple, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, user, "v_get", object))

			_, err = r.admin.Exec(r.ctx, restore)
			require.NoError(t, err)
			restored = true
			bindingAccountCreateCatalog(t, r, true)

			require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID))
			require.Equal(t, []string{"v4", "v4"}, trace.verifiers)
			require.EqualValues(t, 2, trace.censuses.Load())
			require.EqualValues(t, 1, trace.prepares.Load())
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, user, "v_get", object))
			checkVerificationAccess(t, r, target.user, "v_get", object, foreign)
			verificationFinishClaim(t, r, queue, claim)
		})
	}
}

func TestBindingAccountCreateConcurrentJournalRead(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	bindingAccountCreateCatalog(t, r, true)
	target := seedBindingPublicationTarget(t, r, r.a, "journal_read", "project")
	r.repo, _ = fullContractActivate(t, r)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	trace := &bindingAccountCreateMigrationTrace{
		bindingDeltaRollbackTrace: bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, "journal read only")},
	}
	engine := bindingAccountDeltaFullEngine(t, r, trace)
	// A normal index build conflicts with writes to the optional journal.
	// A fresh census and its ACK must complete while the build holds SHARE.
	build, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, build)
	_, err = build.Exec(r.ctx, "LOCK TABLE ONLY kaname_reconcile.binding_account_create_delta IN SHARE MODE")
	require.NoError(t, err)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID))
	require.Equal(t, []string{"v4"}, trace.verifiers)
	require.EqualValues(t, 1, trace.censuses.Load())
	require.EqualValues(t, 1, trace.prepares.Load())
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", "project:"+string(target.project)))
	verificationFinishClaim(t, r, queue, claim)
	require.NoError(t, build.Rollback(r.ctx))
}
