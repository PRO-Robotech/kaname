// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	emptyAccountVerify   = "FROM kaname.authority_binding_verify_empty_account_v1("
	emptyAccountFinalize = "FROM kaname.authority_binding_finalize_empty_account_v1("
)

type bindingEmptyAccountTrace struct {
	verify, receipt, spoolReads, preflight, finalized int
	checkStorage                                      func(context.Context, *pgx.Conn)
	beforeAdmission                                   func()
	beforeReceipt                                     func(context.Context, *pgx.Conn, pgx.TraceQueryStartData)
}

func (tr *bindingEmptyAccountTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if tr.checkStorage != nil && strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter") {
		check := tr.checkStorage
		tr.checkStorage = nil
		check(ctx, conn)
	}
	switch {
	case tr.beforeAdmission != nil && strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter"):
		change := tr.beforeAdmission
		tr.beforeAdmission = nil
		change()
	case strings.Contains(q.SQL, emptyAccountFinalize):
		if tr.beforeReceipt != nil {
			probe := tr.beforeReceipt
			tr.beforeReceipt = nil
			probe(ctx, conn, q)
		}
		tr.receipt++
	case strings.Contains(q.SQL, emptyAccountVerify):
		tr.verify++
	case strings.Contains(q.SQL, "SELECT seq,body FROM pg_temp.kaname_binding_stage WHERE phase="):
		tr.spoolReads++
	case strings.Contains(q.SQL, "SELECT kaname.authority_grant_mutation_preflight("):
		tr.preflight++
	case strings.Contains(q.SQL, "SELECT kaname.authority_binding_stage_sequence_finalize_v3("):
		tr.finalized++
	}
	return ctx
}

func (*bindingEmptyAccountTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func emptyAccountFixture(t *testing.T, r protocolRig) (domain.AccessBindingID, string) {
	t.Helper()
	user := seedMemberUser(t, r.ctx, r.admin, r.a, "empty-account-proof")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
	require.NoError(t, err)
	binding := groupLifecycleBinding(t, r, r.a, user, "empty_account_proof",
		domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	return binding, user
}

func emptyAccountClaim(t *testing.T, r protocolRig, queue *kanamepg.BindingWorkQueue, binding domain.AccessBindingID, generation int64) seed.BindingClaim {
	t.Helper()
	require.NoError(t, queue.RequestBinding(r.ctx, binding, generation))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, binding, claim.ID)
	require.Equal(t, generation, claim.Generation)
	claim.Observation = &seed.BindingObservation{}
	return claim
}

func verifyEmptyAccountCommitted(t *testing.T, r protocolRig, claim seed.BindingClaim, requested int64) {
	t.Helper()
	var applied, queued, completed int64
	var result string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT applied_generation,requested,completed,applied_result
        FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 AND lease_token=$2::uuid`, claim.ID, claim.Token).
		Scan(&applied, &queued, &completed, &result))
	require.Equal(t, claim.Generation, applied)
	require.Equal(t, requested, queued)
	require.Less(t, completed, applied)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, result)
}

// Inspect the actual RR spool on the same backend before writer admission.
// Storage is independent of which verifier the admitted transaction finds.
func checkBindingSpoolStorage(t *testing.T, empty bool) func(context.Context, *pgx.Conn) {
	return func(ctx context.Context, conn *pgx.Conn) {
		t.Helper()
		var plain, indexed, toasted, hasRows bool
		require.NoError(t, conn.QueryRow(ctx, `
            SELECT a.attstorage='p', EXISTS (SELECT FROM pg_catalog.pg_index i WHERE i.indrelid=c.oid),
                   c.reltoastrelid<>0, EXISTS (SELECT FROM ONLY pg_temp.kaname_binding_stage)
            FROM pg_catalog.pg_class c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
            WHERE c.oid='pg_temp.kaname_binding_stage'::regclass AND c.relpersistence='t'
              AND c.relowner=current_user::regrole AND a.attname='body' AND a.attnotnull`).
			Scan(&plain, &indexed, &toasted, &hasRows))
		require.Equal(t, empty, plain)
		require.Equal(t, !empty, indexed)
		require.Equal(t, !empty, toasted)
		require.Equal(t, !empty, hasRows)
	}
}

func TestBindingEmptyAccountMigrationReceiptAndRealWrite(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_binding_empty_account.sql")
	require.EqualValues(t, 20261228044335, stage.version)
	require.EqualValues(t, 20261228044332, previous)
	predecessor := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, predecessor)
	base := context.WithoutCancel(r.ctx)
	r = bindingFunctionalRequestRig(t, r, base)
	provider := historicalMigrationProvider(t, r, predecessor)
	id, user := emptyAccountFixture(t, r)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-migration")

	for _, phase := range []struct {
		name    string
		migrate func(context.Context) (*goose.MigrationResult, error)
	}{
		{"up-between-rr-reads", provider.UpByOne},
		{"down-between-rr-reads", provider.Down},
	} {
		if !t.Run(phase.name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			verifyEmptyAccountMigrationDuringRR(t, r, id, user, stage.version, phase.migrate)
		}) {
			return
		}
	}

	up, err := provider.UpByOne(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, up.Source.Version)

	for i, phase := range []string{"real-write", "empty", "down", "re-up", "damaged"} {
		t.Run(phase, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			trace := &bindingEmptyAccountTrace{checkStorage: checkBindingSpoolStorage(t, phase != "real-write")}
			switch phase {
			case "down":
				trace.beforeAdmission = func() {
					down, err := provider.Down(r.ctx)
					require.NoError(t, err)
					require.Equal(t, stage.version, down.Source.Version)
				}
			case "re-up":
				trace.beforeAdmission = func() {
					up, err := provider.UpByOne(r.ctx)
					require.NoError(t, err)
					require.Equal(t, stage.version, up.Source.Version)
				}
			case "damaged":
				_, err := r.admin.Exec(r.ctx, `ALTER FUNCTION kaname.authority_binding_verify_empty_account_v1
                    (text,text[],jsonb,bigint,uuid,boolean,integer,integer) SECURITY INVOKER`)
				require.NoError(t, err)
			}
			claim := emptyAccountClaim(t, r, queue, id, int64(i+1))
			engine := bindingStageEngine(t, r, trace)
			err := engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id)
			require.Nil(t, trace.checkStorage)
			require.Nil(t, trace.beforeAdmission, "schema change must run after RR and before signed entry")
			if phase == "damaged" {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				require.Zero(t, trace.verify)
				require.Zero(t, trace.preflight)
				require.Zero(t, trace.receipt)
				verificationAssertUnapplied(t, r, claim)
				_, err := r.admin.Exec(r.ctx, `ALTER FUNCTION kaname.authority_binding_verify_empty_account_v1
                    (text,text[],jsonb,bigint,uuid,boolean,integer,integer) SECURITY DEFINER;
                    DROP FUNCTION kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)`)
				require.NoError(t, err)
				require.ErrorIs(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id), kaname.ErrSourceUnconfirmed)
				require.Zero(t, trace.receipt)
				verificationAssertUnapplied(t, r, claim)
				return
			}
			require.NoError(t, err)
			verifyEmptyAccountCommitted(t, r, claim, claim.Generation)
			// An apparent failure at the caller still resolves to the durable
			// result from the committed writer transaction.
			outcome, err := queue.AcknowledgeBinding(r.ctx, claim, seed.BindingConvergeOutcomeFailed)
			require.NoError(t, err)
			require.Equal(t, seed.BindingConvergeOutcomeConverged, outcome)
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "v_get", "account:"+r.a))
			require.Len(t, claim.Observation.Attempts, 1)
			timing := claim.Observation.Attempts[0]
			require.Equal(t, phase == "empty" || phase == "re-up", timing.EmptyAccount)
			require.NotNil(t, timing.ApplyPhases)
			require.NotNil(t, timing.ApplyPhases.Receipt)
			require.NotNil(t, timing.ApplyPhases.Commit)
			switch phase {
			case "empty", "re-up":
				require.Equal(t, bindingEmptyAccountTrace{verify: 1, receipt: 1, spoolReads: 2}, *trace)
				require.Equal(t, "accounts", timing.Path)
				require.NotNil(t, timing.Staged.WriterPrepare)
				require.Nil(t, timing.Staged.RRCommandSpool)
				require.NotNil(t, timing.ApplyPhases.Rejections)
				require.NotNil(t, timing.ApplyPhases.ReadCommands)
				require.NotNil(t, timing.ApplyPhases.ExecuteCommands)
				require.Zero(t, *timing.ApplyPhases.ExecuteCommands)
			default:
				require.Zero(t, trace.verify)
				require.Equal(t, 1, trace.preflight)
				require.Equal(t, 1, trace.finalized)
			}
		})
	}
}

func verifyEmptyAccountMigrationDuringRR(t *testing.T, r protocolRig, id domain.AccessBindingID, user string, version int64,
	migrate func(context.Context) (*goose.MigrationResult, error),
) {
	t.Helper()
	reader, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, reader)
	var binding domain.AccessBindingID
	require.NoError(t, reader.QueryRow(r.ctx, "SELECT id FROM ONLY kaname.access_bindings WHERE id=$1", id).Scan(&binding))
	require.Equal(t, id, binding)

	writer, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, writer)
	_, err = protocolEnter(r.ctx, writer, r.intent(r.b), "participant")
	require.NoError(t, err)
	group := ids.NewID("grp")
	_, err = writer.Exec(r.ctx, "INSERT INTO kaname.groups(id,account_id,name) VALUES($1,$2,$1)", group, r.b)
	require.NoError(t, err)
	writerPID := int32(writer.Conn().PgConn().PID())

	ctx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	var result *goose.MigrationResult
	var migrationErr error
	go func() {
		defer close(done)
		result, migrationErr = migrate(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waiting bool
		require.NoError(c, r.admin.QueryRow(ctx, `SELECT EXISTS (
            SELECT FROM pg_catalog.pg_locks l
             WHERE l.locktype='advisory' AND l.classid=1262569283::oid AND l.objid=0 AND l.objsubid=2
               AND l.mode='ExclusiveLock' AND NOT l.granted
               AND $1=ANY(pg_catalog.pg_blocking_pids(l.pid)))`, writerPID).Scan(&waiting))
		require.True(c, waiting, "migration must wait for the admitted writer on AUTH")
	}, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, writer.Commit(ctx))

	// The migration must finish while the reader still holds the parent table
	// lock. The reader can then continue to the subject rows in its old snapshot.
	stageWait(t, r, done)
	require.NoError(t, migrationErr)
	require.Equal(t, version, result.Source.Version)
	var subject string
	require.NoError(t, reader.QueryRow(ctx, "SELECT subject_id FROM ONLY kaname.access_binding_subjects WHERE binding_id=$1", id).Scan(&subject))
	require.Equal(t, user, subject)
	require.NoError(t, reader.Commit(ctx))
}

func TestBindingEmptyAccountReceiptWaitAndTakeover(t *testing.T) {
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	id, _ := emptyAccountFixture(t, r)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, id))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-wait")
	claim := emptyAccountClaim(t, r, queue, id, 1)

	lock, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, lock)
	_, err = lock.Exec(r.ctx, `SELECT 1 FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 FOR UPDATE`, id)
	require.NoError(t, err)
	barrier := stageBarrier(t, emptyAccountFinalize)
	engine := bindingStageEngine(t, r, barrier)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	t.Cleanup(cancel)
	sweep := make(chan error, 1)
	go func() { sweep <- engine.SweepBinding(ctx, id) }()
	stageWait(t, r, barrier.reached)
	verificationAssertUnapplied(t, r, claim)
	close(barrier.release)
	waitUntilBindingReceiptIsBlocked(t, r, barrier.pid.Load())
	_, err = lock.Exec(r.ctx, `UPDATE ONLY kaname.binding_reconcile_work SET requested=$2 WHERE binding_id=$1`, id, claim.Generation+1)
	require.NoError(t, err)
	require.NoError(t, lock.Commit(r.ctx))
	select {
	case err := <-sweep:
		require.NoError(t, err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	verifyEmptyAccountCommitted(t, r, claim, claim.Generation+1)
	acked, err := queue.AcknowledgeBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, acked)

	next, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, next.ID)
	require.Equal(t, claim.Generation+1, next.Generation)

	// The queue wait has its own deadline while the surrounding request and
	// the same lease remain live.
	blocker, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, blocker)
	_, err = blocker.Exec(r.ctx, `SELECT 1 FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 FOR UPDATE`, id)
	require.NoError(t, err)
	timeout := &bindingEmptyAccountTrace{}
	err = bindingStageEngine(t, r, timeout).SweepBinding(seed.WithBindingClaim(r.ctx, next), id)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, r.ctx.Err())
	require.Equal(t, 1, timeout.receipt)
	require.NoError(t, blocker.Rollback(r.ctx))
	verificationAssertUnapplied(t, r, next)

	old := startVerificationSweep(t, r, next, false, emptyAccountFinalize)
	pause := old.pause(t)
	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.binding_reconcile_work
        SET lease_until=clock_timestamp()-interval '1 second' WHERE binding_id=$1 AND lease_token=$2::uuid`, id, next.Token)
	require.NoError(t, err)
	peer := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-takeover")
	taken, err := peer.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, next.Generation, taken.Generation)
	require.NotEqual(t, next.Token, taken.Token)
	close(pause.resume)
	stageWait(t, r, old.done)
	require.ErrorIs(t, old.err, seed.ErrBindingClaimLost)
	verificationAssertUnapplied(t, r, taken)
	acked, err = queue.AcknowledgeBinding(r.ctx, next, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.Empty(t, acked)
	trace := &bindingEmptyAccountTrace{}
	require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, taken), id))
	require.Equal(t, bindingEmptyAccountTrace{verify: 1, receipt: 1, spoolReads: 2}, *trace)
	verifyEmptyAccountCommitted(t, r, taken, taken.Generation)
}

func TestBindingEmptyAccountRegisteredOwner(t *testing.T) {
	world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	r := bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.ctx))
	store := personalBootstrapRegistrationStore(t, r, seat)
	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})
	out, err := registrar.Execute(r.ctx, registration.Input{
		Email: "empty-account-registered-owner@example.invalid", Password: "correct-horse-battery-staple-9",
	})
	require.NoError(t, err)
	require.False(t, out.Invited)
	var binding domain.AccessBindingID
	var requested int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT b.id,coalesce(w.requested,0) FROM ONLY kaname.access_bindings b
        LEFT JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=b.id
        WHERE b.resource_type='account' AND b.resource_id=$1 AND b.subject_id=$2 AND b.role_id=$3`,
		out.View.User.AccountID, out.View.User.ID, domain.OwnerRoleID).Scan(&binding, &requested))
	require.Positive(t, requested, "registration itself enqueued the owner binding")
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-registered-owner")
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, binding, claim.ID)
	require.Equal(t, requested, claim.Generation)
	claim.Observation = &seed.BindingObservation{}

	// Complete the real post-registration work before the steady-state sweep.
	// The registered owner already has its anchor grant. Its complete
	// materialization still takes the existing write path on the first sweep.
	warmup := bindingStageEngine(t, r, nil)
	require.NoError(t, warmup.SweepBinding(seed.WithBindingClaim(r.ctx, claim), binding))
	require.Len(t, claim.Observation.Attempts, 1)
	require.NotNil(t, claim.Observation.Attempts[0].Staged.RRCommandSpool)
	outcome, err := queue.AcknowledgeBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, outcome)

	claim = emptyAccountClaim(t, r, queue, binding, requested+1)
	trace := &bindingEmptyAccountTrace{}
	require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, claim), binding))
	require.Equal(t, bindingEmptyAccountTrace{verify: 1, receipt: 1, spoolReads: 2}, *trace)
	verifyEmptyAccountCommitted(t, r, claim, claim.Generation)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Nil(t, claim.Observation.Attempts[0].Staged.RRCommandSpool)
	require.True(t, claim.Observation.Attempts[0].EmptyAccount)
}

func TestBindingEmptyAccountSweepAfterPreparedWriteOnSameBackend(t *testing.T) {
	r := writerProtocolRig(t)
	id, user := emptyAccountFixture(t, r)
	group, actor, member := membershipFixture(t, r)
	require.NoError(t, bindingStageEngine(t, r, nil).ConvergeBinding(r.ctx, id))

	trace := &bindingEmptyAccountTrace{}
	config := r.runtime.Config()
	config.MaxConns = 1
	config.MinConns = 0
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(r.ctx, config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime, r.repo = pool, kanamepg.New(pool, nil)
	full, contract := fullContractActivate(t, r)
	r.repo = full
	r.ctx = contract.Context(r.ctx)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, full, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	add := groupapp.NewAddMemberUseCase(full, ops).
		WithGroupAdditionAuthorityWriter(writers).
		WithGroupAdditionAuthorityAdmission(writers)
	op, err := add.Execute(declarerCtx(r.ctx, actor), groupapp.AddMemberInput{
		GroupID: group.ID, MemberType: domain.SubjectTypeServiceAccount, MemberID: domain.SubjectID(member),
	})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	membershipCounts(t, r, string(group.ID), "service_account:"+member, 1)

	var backend uint32
	var program, effects bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT pg_backend_pid(),
		pg_catalog.to_regclass('pg_temp.kaname_authority_sequence_program') IS NOT NULL,
		pg_catalog.to_regclass('pg_temp.kaname_authority_sequence_effects') IS NOT NULL`).Scan(&backend, &program, &effects))
	require.True(t, program && effects, "the committed group operation leaves reusable sequence storage")
	*trace = bindingEmptyAccountTrace{checkStorage: func(ctx context.Context, conn *pgx.Conn) {
		require.Equal(t, backend, conn.PgConn().PID())
		checkBindingSpoolStorage(t, true)(ctx, conn)
	}}
	engine := bindingStageEngine(t, r, nil)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-after-prepared-write")
	claim := emptyAccountClaim(t, r, queue, id, 1)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
	require.Equal(t, bindingEmptyAccountTrace{spoolReads: 4, preflight: 1, finalized: 1}, *trace)
	checkBackend := func() {
		t.Helper()
		var pid uint32
		var clean bool
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT pg_backend_pid(),
			pg_catalog.to_regclass('pg_temp.kaname_sequence_expectation') IS NULL
			AND pg_catalog.to_regclass('pg_temp.kaname_authority_sequence_program') IS NULL
			AND pg_catalog.to_regclass('pg_temp.kaname_authority_sequence_effects') IS NULL`).Scan(&pid, &clean))
		require.Equal(t, backend, pid)
		require.True(t, clean)
	}
	checkBackend()
	verifyEmptyAccountCommitted(t, r, claim, 1)
	require.Len(t, claim.Observation.Attempts, 1)
	require.False(t, claim.Observation.Attempts[0].EmptyAccount)
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "v_get", "account:"+r.a))
	ok, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)

	*trace = bindingEmptyAccountTrace{}
	claim = emptyAccountClaim(t, r, queue, id, 2)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
	require.Equal(t, bindingEmptyAccountTrace{verify: 1, receipt: 1, spoolReads: 2}, *trace)
	checkBackend()
	verifyEmptyAccountCommitted(t, r, claim, 2)
	require.Len(t, claim.Observation.Attempts, 1)
	require.True(t, claim.Observation.Attempts[0].EmptyAccount)
}

func TestBindingEmptyAccountExpiresWhileWaitingForReceipt(t *testing.T) {
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	id, _ := emptyAccountFixture(t, r)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, id))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-expiry")
	claim := emptyAccountClaim(t, r, queue, id, 1)
	var expires time.Time
	require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE kaname.access_bindings
        SET expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1 RETURNING expires_at`, id).Scan(&expires))
	lock, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, lock)
	_, err = lock.Exec(r.ctx, `SELECT 1 FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 FOR UPDATE`, id)
	require.NoError(t, err)

	// Hold the first empty command read until just before the deadline.
	// The writer then waits on the real queue row across expiry.
	barrier := stageBarrier(t, "SELECT seq,body FROM pg_temp.kaname_binding_stage WHERE phase=")
	engine := bindingStageEngine(t, r, barrier)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- engine.SweepBinding(ctx, id) }()
	stageWait(t, r, barrier.reached)
	_, err = lock.Exec(r.ctx, `SELECT pg_sleep_until($1)`, expires.Add(-350*time.Millisecond))
	require.NoError(t, err)
	close(barrier.release)
	waitUntilBindingReceiptIsBlocked(t, r, barrier.pid.Load())
	_, err = lock.Exec(r.ctx, `SELECT pg_sleep_until($1)`, expires.Add(10*time.Millisecond))
	require.NoError(t, err)
	require.NoError(t, lock.Commit(r.ctx))

	select {
	case err := <-result:
		require.NoError(t, err, "a fresh snapshot can skip the now-expired binding")
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	verificationAssertUnapplied(t, r, claim)
	require.Len(t, claim.Observation.Attempts, 2)
	first, second := claim.Observation.Attempts[0], claim.Observation.Attempts[1]
	require.NotEmpty(t, first.Conflict)
	require.NotNil(t, first.ApplyPhases.Receipt)
	require.Nil(t, first.ApplyPhases.Commit)
	require.True(t, second.SkippedApply)
}

func TestBindingEmptyAccountFinalizeIsAtomicInSavepoint(t *testing.T) {
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	id, _ := emptyAccountFixture(t, r)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, id))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-savepoint")
	claim := emptyAccountClaim(t, r, queue, id, 1)

	trace := &bindingEmptyAccountTrace{beforeReceipt: func(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) {
		requireUnapplied := func() {
			var untouched bool
			require.NoError(t, conn.QueryRow(ctx, `SELECT applied_generation IS NULL AND applied_result IS NULL
                FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1`, id).Scan(&untouched))
			require.True(t, untouched)
		}
		requireUnapplied()
		for _, limit := range [][2]int{{7, 10}, {8, 9}, {8, 10}} {
			_, err := conn.Exec(ctx, "SAVEPOINT empty_receipt_probe")
			require.NoError(t, err)
			args := slices.Clone(q.Args)
			args[5], args[6] = limit[0], limit[1]
			completeBudget := limit == [2]int{8, 10}
			if completeBudget {
				// The owner will see a nonempty spool after the invoker's
				// UPDATE. This fails before the main-XID receipt check.
				_, err = conn.Exec(ctx, `INSERT INTO pg_temp.kaname_binding_stage(seq,phase,body) VALUES(1,0,'{}')`)
				require.NoError(t, err)
			}
			_, err = conn.Exec(ctx, q.SQL, args...)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			if completeBudget {
				require.Equal(t, "42501", pgErr.Code)
				require.Equal(t, "empty account binding spool differs from owner program", pgErr.Message)
			} else {
				require.Equal(t, "54000", pgErr.Code)
				require.Equal(t, "empty account binding receipt budget exceeded", pgErr.Message)
			}
			_, err = conn.Exec(ctx, "ROLLBACK TO SAVEPOINT empty_receipt_probe")
			require.NoError(t, err)
			_, err = conn.Exec(ctx, "RELEASE SAVEPOINT empty_receipt_probe")
			require.NoError(t, err)
			requireUnapplied()
		}
	}}
	require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, claim), id))
	require.Nil(t, trace.beforeReceipt)
	verifyEmptyAccountCommitted(t, r, claim, claim.Generation)
}

func TestBindingEmptyAccountP8RepairsMissingTuple(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	t.Run("missing-tuple", testBindingEmptyAccountP8RepairsMissingTuple)
	t.Run("logical-restore-acl", testBindingEmptyAccountLogicalRestoreACL)
}

func testBindingEmptyAccountP8RepairsMissingTuple(t *testing.T) {
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	id, user := emptyAccountFixture(t, r)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-account-p8")
	require.NoError(t, bindingStageEngine(t, r, nil).ConvergeBinding(r.ctx, id))

	complete := emptyAccountClaim(t, r, queue, id, 1)
	trace := &bindingEmptyAccountTrace{checkStorage: checkBindingSpoolStorage(t, true)}
	require.NoError(t, bindingStageEngine(t, r, trace).ConvergeBinding(seed.WithBindingClaim(r.ctx, complete), id))
	require.Equal(t, bindingEmptyAccountTrace{verify: 1, receipt: 1, spoolReads: 2}, *trace)
	verifyEmptyAccountCommitted(t, r, complete, 1)
	acked, err := queue.AcknowledgeBinding(r.ctx, complete, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, acked)

	subject, object := "user:"+user, "account:"+r.a
	tag, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.access_binding_emitted_tuples
        WHERE binding_id=$1 AND fga_user=$2 AND relation='v_get' AND object=$3`, id, subject, object)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, subject, "v_get", object))
	missing := emptyAccountClaim(t, r, queue, id, 2)
	trace = &bindingEmptyAccountTrace{checkStorage: checkBindingSpoolStorage(t, false)}
	require.NoError(t, bindingStageEngine(t, r, trace).ConvergeBinding(seed.WithBindingClaim(r.ctx, missing), id))
	require.Nil(t, trace.checkStorage)
	require.Zero(t, trace.verify)
	require.Zero(t, trace.receipt)
	require.Equal(t, 1, trace.preflight)
	require.Equal(t, 1, trace.finalized)
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, subject, "v_get", object))
	verifyEmptyAccountCommitted(t, r, missing, 2)
}

func waitUntilBindingReceiptIsBlocked(t *testing.T, r protocolRig, pid uint32) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var blocked bool
		require.NoError(c, r.admin.QueryRow(r.ctx, `SELECT cardinality(pg_blocking_pids($1::integer))>0`, int64(pid)).Scan(&blocked))
		require.True(c, blocked)
	}, 700*time.Millisecond, 10*time.Millisecond)
}

// The isolated client loses the answer to the writer COMMIT, after the
// verified application and before the queue ACK. The RR transaction must
// still commit normally, as must all connections used by the observing peer.
type emptyAccountCommitLoss struct {
	loss   *operationExecutionReplyLoss
	next   atomic.Pointer[operationExecutionReplyLoss]
	writer atomic.Uint32
	armed  atomic.Bool
}

func (l *emptyAccountCommitLoss) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, emptyAccountFinalize) {
		l.writer.Store(conn.PgConn().PID())
	}
	if strings.EqualFold(q.SQL, "commit") && l.writer.Load() == conn.PgConn().PID() && l.armed.CompareAndSwap(false, true) {
		l.next.Store(l.loss)
	}
	return ctx
}
func (*emptyAccountCommitLoss) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBindingEmptyAccountFullTakeover(t *testing.T) {
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	id, user := emptyAccountFixture(t, r)
	fullContractActivate(t, r)
	peerEngine := bindingAccountDeltaFullEngine(t, r, nil)
	require.NoError(t, peerEngine.ReconcileBindingForward(r.ctx, id))
	// Foreground calls without a lease must never need a queue receipt.
	require.NoError(t, peerEngine.ReconcileBindingForward(r.ctx, id))
	require.NoError(t, peerEngine.ReconcileBinding(r.ctx, id))
	require.NoError(t, peerEngine.SweepBinding(r.ctx, id))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "empty-before-loss")
	first := emptyAccountClaim(t, r, queue, id, 1)
	loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: r.ctx}
	release := sync.OnceFunc(func() { close(loss.release) })
	defer release()
	observe := &emptyAccountCommitLoss{loss: loss}
	cfg := r.runtime.Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: &observe.next}, nil
	}
	worker := r
	worker.runtime = openSecretSweepReplica(t, cfg)
	engine := bindingAccountDeltaFullEngine(t, worker, observe)
	done := make(chan error, 1)
	go func() { done <- engine.SweepBinding(seed.WithBindingClaim(r.ctx, first), id) }()
	select {
	case <-loss.reached:
	case err := <-done:
		t.Fatalf("expected the empty-account commit response, early return: %v", err)
	case <-r.ctx.Done():
		t.Fatal("missing empty-account commit response")
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var applied bool
		if assert.NoError(c, r.runtime.QueryRow(r.ctx, `SELECT applied_generation=$2 AND applied_result='converged' AND completed<$2
         FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1`, id, first.Generation).Scan(&applied)) {
			assert.True(c, applied)
		}
	}, 5*time.Second, 20*time.Millisecond)
	release()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-r.ctx.Done():
		t.Fatal("lost commit did not return")
	}
	require.Len(t, first.Observation.Attempts, 1)
	require.False(t, first.Observation.Attempts[0].EmptyAccount, "unknown commit cannot attest success")
	peer := kanamepg.NewBindingWorkQueue(r.runtime, "empty-recovery")
	require.NoError(t, peer.RequestBinding(r.ctx, id, 2))
	verifyEmptyAccountCommitted(t, r, first, 2)
	tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second'
        WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_generation=$3`, id, first.Token, first.Generation)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	recovered, err := peer.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, recovered.ID)
	require.Equal(t, first.Generation, recovered.Generation)
	require.NotEqual(t, first.Token, recovered.Token)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, recovered.Applied)
	recovered.Observation = &seed.BindingObservation{Attempts: []seed.BindingAttemptTiming{}}
	require.Equal(t, "empty-recovery", verificationFinishClaim(t, r, peer, recovered).worker)
	ok, err := queue.FinishBinding(r.ctx, first, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.False(t, ok)
	next, err := peer.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, next.ID)
	require.Equal(t, first.Generation+1, next.Generation)
	require.Empty(t, next.Applied)
	next.Observation = &seed.BindingObservation{}
	require.NoError(t, peerEngine.ConvergeBinding(seed.WithBindingClaim(r.ctx, next), id))
	require.Len(t, next.Observation.Attempts, 1)
	require.True(t, next.Observation.Attempts[0].EmptyAccount)
	verificationFinishClaim(t, r, peer, next)
	var rows, resumed, measured int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),
       count(*) FILTER(WHERE generation=$2 AND recovered AND attempts='[]'::jsonb),
       count(*) FILTER(WHERE generation=$3 AND NOT recovered AND attempts->-1->'empty_account'='true'::jsonb)
       FROM ONLY kaname.binding_reconcile_observation WHERE binding_id=$1`, id, first.Generation, next.Generation).Scan(&rows, &resumed, &measured))
	require.Equal(t, []int{2, 1, 1}, []int{rows, resumed, measured})
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "v_get", "account:"+r.a))
}
