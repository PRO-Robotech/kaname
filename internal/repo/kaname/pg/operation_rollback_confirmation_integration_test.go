// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	gdapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/grant_delegation"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type operationRollbackTrace struct {
	next     atomic.Pointer[operationExecutionReplyLoss]
	loss     *operationExecutionReplyLoss
	observed chan uint32
}

func (f *operationRollbackTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(data.SQL, "rollback") && conn.PgConn().TxStatus() == 'E' {
		f.observed <- conn.PgConn().PID()
		f.next.Store(f.loss)
	}
	return ctx
}

func (*operationRollbackTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func operationRollbackWriterPool(t *testing.T, baseline *pgxpool.Pool, lost bool) (*pgxpool.Pool, *operationRollbackTrace) {
	t.Helper()
	trace := &operationRollbackTrace{observed: make(chan uint32, 4)}
	config := baseline.Config()
	config.ConnConfig.Tracer = trace
	if lost {
		trace.loss = &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: t.Context()}
		dial := config.ConnConfig.DialFunc
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return operationExecutionFaultConn{Conn: conn, next: &trace.next}, nil
		}
	}
	return openSecretSweepReplica(t, config), trace
}

func (f *operationRollbackTrace) awaitRollback(t *testing.T, r protocolRig) {
	t.Helper()
	var pid uint32
	select {
	case pid = <-f.observed:
	case <-r.ctx.Done():
		t.Fatal("the operation did not roll back the failed transaction")
	}
	if f.loss == nil {
		return
	}
	select {
	case <-f.loss.reached:
	case <-r.ctx.Done():
		t.Fatal("the writer did not try to read the ROLLBACK response")
	}
	// A separate primary connection proves PostgreSQL finished ROLLBACK
	// while the writer is still waiting for a reply it will never receive.
	require.Eventually(t, func() bool {
		var settled bool
		err := r.admin.QueryRow(r.ctx, `SELECT state='idle' AND lower(query)='rollback' AND xact_start IS NULL
			FROM pg_stat_activity WHERE pid=$1`, int32(pid)).Scan(&settled)
		return err == nil && settled
	}, 3*time.Second, 10*time.Millisecond)
	close(f.loss.release)
}

func testOperationRollbackConfirmation(t *testing.T, r protocolRig, baseline *pgxpool.Pool, hook, mode string, retry bool,
	start func(*pgxpool.Pool, operations.Repo) (*operations.Operation, error), snapshot func() string) {
	t.Helper()
	var version int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	_, err := r.admin.Exec(r.ctx, `
		CREATE SEQUENCE public.operation_rollback_attempts;
		CREATE FUNCTION public.operation_rollback_first_conflict() RETURNS trigger
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
		BEGIN
			IF nextval('public.operation_rollback_attempts') = 1 AND TG_ARGV[0]::boolean THEN
				RAISE EXCEPTION 'operation rollback fixture conflict' USING ERRCODE = '40001';
			END IF;
			RETURN NULL;
		END $$;
		CREATE TRIGGER operation_rollback_first_conflict `+hook+`
		EXECUTE FUNCTION public.operation_rollback_first_conflict('`+strconv.FormatBool(mode != "commit")+`');`)
	require.NoError(t, err)

	lost := mode == "lost-rollback-reply"
	writer, trace := operationRollbackWriterPool(t, baseline, lost)
	ops := bindingOperationRepo(t, r)
	before := snapshot()
	op, err := start(writer, ops)
	require.NoError(t, err)
	if mode != "commit" {
		trace.awaitRollback(t, r)
	}
	require.NoError(t, operations.Wait(r.ctx))
	var attempts int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT last_value FROM public.operation_rollback_attempts`).Scan(&attempts))
	state := readOperationExecution(t, r.ctx, r.admin, op.ID)
	require.NotNil(t, state.token)
	if lost {
		require.Equal(t, 1, attempts)
		require.False(t, state.done)
		require.Nil(t, state.effect)
		require.Nil(t, state.responseType)
		require.Nil(t, state.errorCode)
		read, err := ops.Get(r.ctx, op.ID)
		require.NoError(t, err)
		require.False(t, read.Done)
		require.Equal(t, before, snapshot())
		return
	}
	if mode == "confirmed-rollback" && !retry {
		require.Equal(t, 1, attempts)
		require.True(t, state.done)
		require.Nil(t, state.effect)
		require.Nil(t, state.responseType)
		require.NotNil(t, state.errorCode)
		require.EqualValues(t, codes.Aborted, *state.errorCode)
		require.Equal(t, before, snapshot())
		return
	}
	wantAttempts := 1
	if mode == "confirmed-rollback" {
		wantAttempts++
	}
	require.Equal(t, wantAttempts, attempts)
	require.True(t, state.done)
	require.NotNil(t, state.effect)
	require.Equal(t, "applied", *state.effect)
	require.NotNil(t, state.responseType)
	require.Nil(t, state.errorCode)
	require.NotEqual(t, before, snapshot())
}

func TestOperationWriteOpenRollbackConfirmation(t *testing.T) {
	for _, mode := range []string{"confirmed-rollback", "lost-rollback-reply"} {
		t.Run(mode, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			account, binding := sevenCRUDSeedAccount(t, r, "rollback-open-account")
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			lost := mode == "lost-rollback-reply"
			writer, trace := operationRollbackWriterPool(t, r.runtime, lost)
			var writerPID, blockerPID, version int
			require.NoError(t, writer.QueryRow(r.ctx, `SELECT pg_backend_pid(), current_setting('server_version_num')::int`).Scan(&writerPID, &version))
			require.Equal(t, 16, version/10000)
			blocker, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, blocker)
			require.NoError(t, blocker.QueryRow(r.ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(1262569292,0)`).Scan(&blockerPID))
			ops := bindingOperationRepo(t, r)
			remove := accountapp.NewDeleteAccountUseCase(kanamepg.New(writer, nil), ops)
			snapshot := func() string {
				return operationRollbackSnapshot(t, r, `SELECT jsonb_build_array(
					(SELECT to_jsonb(a) FROM ONLY kaname.accounts a WHERE id=$1),
					(SELECT to_jsonb(b) FROM ONLY kaname.access_bindings b WHERE id=$2))`, account.ID, binding)
			}
			before := snapshot()
			op, err := remove.Execute(declarerCtx(r.ctx, string(account.OwnerUserID)), account.ID)
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				var waiting bool
				err := r.admin.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
					WHERE pid=$1 AND query='SELECT pg_advisory_xact_lock(1262569292,0)'
					AND wait_event_type='Lock' AND $2=ANY(pg_blocking_pids(pid)))`, writerPID, blockerPID).Scan(&waiting)
				return err == nil && waiting
			}, 5*time.Second, 10*time.Millisecond)
			var cancelled bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_cancel_backend($1)`, writerPID).Scan(&cancelled))
			require.True(t, cancelled)
			trace.awaitRollback(t, r)
			require.NoError(t, operations.Wait(r.ctx))
			require.NoError(t, blocker.Rollback(r.ctx))
			state := readOperationExecution(t, r.ctx, r.admin, op.ID)
			require.NotNil(t, state.token)
			require.Nil(t, state.effect)
			require.Nil(t, state.responseType)
			require.Equal(t, before, snapshot())
			read, err := ops.Get(r.ctx, op.ID)
			require.NoError(t, err)
			if lost {
				require.False(t, state.done)
				require.Nil(t, state.errorCode)
				require.False(t, read.Done)
			} else {
				require.True(t, state.done)
				require.NotNil(t, state.errorCode)
				require.True(t, read.Done)
			}
		})
	}
}

func operationRollbackSnapshot(t *testing.T, r protocolRig, resource string, args ...any) string {
	t.Helper()
	var result string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array((`+resource+`),
		(SELECT count(*) FROM ONLY kaname.audit_outbox),
		(SELECT count(*) FROM ONLY kaname.fga_outbox),
		(SELECT count(*) FROM ONLY kaname.subject_change_outbox),
		(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox))::text`, args...).Scan(&result))
	return result
}

func TestAccessBindingOperationRollbackConfirmation(t *testing.T) {
	for _, route := range []string{"gen1-update", "legacy-delete"} {
		for _, mode := range []string{"confirmed-rollback", "lost-rollback-reply"} {
			t.Run(route+"/"+mode, func(t *testing.T) {
				r, owner := writerProtocolRigBeforePreparation(t)
				actor := bindingPublicOwner(t, r)
				target := stageBinding(t, r, r.a, false)
				ctx := declarerCtx(r.ctx, actor)
				snapshot := func() string {
					return operationRollbackSnapshot(t, r, `SELECT to_jsonb(b) FROM ONLY kaname.access_bindings b WHERE id=$1`, target)
				}
				if route == "legacy-delete" {
					groupLifecycleBinding(t, r, r.a, actor, "rollback_binding_delete_method",
						domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"delete"}})
					require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
					const hook = "AFTER DELETE ON kaname.access_bindings FOR EACH ROW"
					testOperationRollbackConfirmation(t, r, r.runtime, hook, mode, true, func(pool *pgxpool.Pool, ops operations.Repo) (*operations.Operation, error) {
						repo := kanamepg.New(pool, nil)
						remove := bindingapp.NewDeleteAccessBindingUseCase(repo, ops).WithRelationStore(delegationNativeDoor{r: r}, nil)
						return remove.Execute(ctx, target)
					}, snapshot)
					return
				}
				seedBindingUpdateMethod(t, r, actor, target)
				seat, _, _ := roleActorFiniteLogin(t, r)
				tx, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, tx)
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain(); SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
				require.NoError(t, err)
				require.NoError(t, tx.Commit(r.ctx))
				require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
				const hook = "AFTER INSERT ON kaname.resource_reconcile_outbox FOR EACH ROW WHEN (NEW.object_type='iam.accessBinding')"
				testOperationRollbackConfirmation(t, r, seat, hook, mode, true, func(pool *pgxpool.Pool, ops operations.Repo) (*operations.Operation, error) {
					enrolled, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
					require.NoError(t, err)
					update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithEnrolledBindingMetadata(enrolled)
					return update.Execute(ctx, target, []string{"labels"}, false, domain.Labels{"rollback-probe": "updated"})
				}, snapshot)
			})
		}
	}
}

type revokeWriterWithoutExecutor struct {
	kaname.GrantDelegationRevokeWriterFactory
}

func TestGrantDelegationOperationRollbackConfirmation(t *testing.T) {
	for _, route := range []string{"configured-create", "configured-update", "legacy-create", "legacy-update", "legacy-revoke", "staged-revoke-without-executor"} {
		legacyWrite := route == "legacy-create" || route == "legacy-update"
		modes := []string{"confirmed-rollback", "lost-rollback-reply"}
		if legacyWrite {
			modes = append(modes, "commit")
		}
		for _, mode := range modes {
			t.Run(route+"/"+mode, func(t *testing.T) {
				world := delegationUCFixture(t)
				world.r = bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.r.ctx))
				r := world.r
				ctx := declarerCtx(r.ctx, world.owner)
				var id string
				if !strings.HasSuffix(route, "-create") {
					id = world.create(t, world.owner, false)
				}
				if route == "legacy-revoke" || route == "staged-revoke-without-executor" {
					delegationRevokeBindings(t, world, id, 1)
				}
				event := map[string]string{"configured-create": "created", "legacy-create": "created", "configured-update": "updated", "legacy-update": "updated", "legacy-revoke": "revoked", "staged-revoke-without-executor": "revoked"}[route]
				hook := "AFTER INSERT ON kaname.audit_outbox FOR EACH ROW WHEN (NEW.event_type='iam.grant_delegation." + event + "')"
				snapshot := func() string {
					return operationRollbackSnapshot(t, r, `SELECT jsonb_build_array(
						(SELECT jsonb_agg(to_jsonb(g) ORDER BY id) FROM ONLY kaname.grant_delegations g WHERE delegate_id=$1),
						(SELECT jsonb_agg(to_jsonb(b) ORDER BY id) FROM ONLY kaname.access_bindings b WHERE delegation_id=$2))`, world.input.DelegateID, id)
				}
				testOperationRollbackConfirmation(t, r, r.runtime, hook, mode, !legacyWrite, func(pool *pgxpool.Pool, ops operations.Repo) (*operations.Operation, error) {
					repo := kanamepg.New(pool, nil)
					switch route {
					case "legacy-create":
						return gdapp.NewCreateGrantDelegationUseCase(repo, ops, world.source).WithRelationStore(world.door, nil).Execute(ctx, world.input)
					case "legacy-update":
						return gdapp.NewUpdateGrantDelegationUseCase(repo, ops, world.source).WithRelationStore(world.door, nil).Execute(ctx,
							gdapp.UpdateInput{GrantDelegationID: id, SubjectTypes: []string{"SUBJECT_TYPE_SERVICE_ACCOUNT", "SUBJECT_TYPE_USER"}, UpdateMask: []string{"subject_types"}})
					case "configured-create":
						writer, err := kanamepg.NewGrantDelegationParticipant(ctx, repo, r.bundle)
						require.NoError(t, err)
						create := gdapp.NewCreateGrantDelegationUseCase(r.repo, ops, world.source).WithRelationStore(world.door, nil).WithAuthorityWriter(writer)
						return create.Execute(ctx, world.input)
					case "configured-update":
						writer, err := kanamepg.NewGrantDelegationParticipant(ctx, repo, r.bundle)
						require.NoError(t, err)
						update := gdapp.NewUpdateGrantDelegationUseCase(r.repo, ops, world.source).WithRelationStore(world.door, nil).WithAuthorityWriter(writer)
						return update.Execute(ctx, gdapp.UpdateInput{GrantDelegationID: id, SubjectTypes: []string{"SUBJECT_TYPE_SERVICE_ACCOUNT", "SUBJECT_TYPE_USER"}, UpdateMask: []string{"subject_types"}})
					default:
						revoke := gdapp.NewRevokeGrantDelegationUseCase(repo, ops).WithRelationStore(world.door, nil)
						if route == "staged-revoke-without-executor" {
							world.r.repo = repo
							revoke.WithRevokeAuthorityWriter(revokeWriterWithoutExecutor{delegationRevokeParticipant(t, world)})
						}
						return revoke.Execute(ctx, domain.GrantDelegationID(id))
					}
				}, snapshot)
			})
		}
	}
}

func TestAccountDeleteOperationRollbackConfirmation(t *testing.T) {
	const hook = "AFTER INSERT ON kaname.audit_outbox FOR EACH ROW WHEN (NEW.event_type='iam.account.deleted')"
	for _, mode := range []string{"confirmed-rollback", "lost-rollback-reply", "commit"} {
		t.Run("legacy/"+mode, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			account, binding := sevenCRUDSeedAccount(t, r, "rollback-account")
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			snapshot := func() string {
				return operationRollbackSnapshot(t, r, `SELECT jsonb_build_array(
					(SELECT to_jsonb(a) FROM ONLY kaname.accounts a WHERE id=$1),
					(SELECT to_jsonb(u) FROM ONLY kaname.users u WHERE id=$2),
					(SELECT to_jsonb(b) FROM ONLY kaname.access_bindings b WHERE id=$3),
					(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM ONLY kaname.access_binding_emitted_tuples e WHERE binding_id=$3))`,
					account.ID, account.OwnerUserID, binding)
			}
			ctx := declarerCtx(r.ctx, string(account.OwnerUserID))
			testOperationRollbackConfirmation(t, r, r.runtime, hook, mode, false, func(pool *pgxpool.Pool, ops operations.Repo) (*operations.Operation, error) {
				remove := accountapp.NewDeleteAccountUseCase(kanamepg.New(pool, nil), ops)
				return remove.Execute(ctx, account.ID)
			}, snapshot)
		})
	}
	for _, mode := range []string{"confirmed-rollback", "lost-rollback-reply"} {
		t.Run("prepared/"+mode, func(t *testing.T) {
			w := sevenCRUDPublicFixture(t, "account.delete", "")
			r := w.r
			snapshot := func() string { return sevenCRUDSnapshot(t, w) }
			testOperationRollbackConfirmation(t, r, r.runtime, hook, mode, true, func(pool *pgxpool.Pool, ops operations.Repo) (*operations.Operation, error) {
				repo := kanamepg.New(pool, nil)
				contract, err := kanamepg.NewFullWriterContract(r.ctx, repo, r.bundle)
				require.NoError(t, err)
				full, err := repo.WithFullWriterContract(contract)
				require.NoError(t, err)
				ctx := declarerCtx(contract.Context(r.ctx), w.actor)
				writer, err := kanamepg.NewCRUDWriters(ctx, full, r.bundle)
				require.NoError(t, err)
				remove := accountapp.NewDeleteAccountUseCase(full, ops).WithAccountDeleteWriter(writer)
				return remove.Execute(ctx, w.account.ID)
			}, snapshot)
		})
	}
}
