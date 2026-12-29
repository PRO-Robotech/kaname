// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type roleBindingEpochQueryKey struct{}

type roleBindingEpochConflict struct {
	query    string
	message  string
	accounts []string
}

type roleBindingEpochTrace struct {
	*stageQueryBarrier
	conflictOnce sync.Once
	first        chan roleBindingEpochConflict
	resume       chan struct{}
	snapshots    atomic.Int32
	rolledBack   atomic.Bool
	waitPID      atomic.Uint32
	waitIdle     atomic.Bool
}

func (b *roleBindingEpochTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.HasPrefix(q.SQL, "begin isolation level repeatable read"):
		b.snapshots.Add(1)
	case q.SQL == "SELECT pg_catalog.pg_advisory_xact_lock($1::int, $2::int)":
		b.waitIdle.Store(conn.PgConn().TxStatus() == 'I')
		b.waitPID.Store(conn.PgConn().PID())
	}
	ctx = b.stageQueryBarrier.TraceQueryStart(ctx, conn, q)
	return context.WithValue(ctx, roleBindingEpochQueryKey{}, q)
}

func (b *roleBindingEpochTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	query, _ := ctx.Value(roleBindingEpochQueryKey{}).(pgx.TraceQueryStartData)
	if query.SQL == "rollback" && q.Err == nil && conn.PgConn().PID() == b.pid.Load() {
		b.rolledBack.Store(true)
	}
	var failure *pgconn.PgError
	if errors.As(q.Err, &failure) && failure.Code == "40001" {
		b.conflictOnce.Do(func() {
			conflict := roleBindingEpochConflict{query: query.SQL, message: failure.Message}
			if strings.HasPrefix(query.SQL, "SELECT kaname.authority_role_stage_epoch_lock(") {
				conflict.accounts, _ = query.Args[0].([]string)
			}
			b.first <- conflict
			select {
			case <-b.resume:
			case <-ctx.Done():
			}
		})
	}
}

func TestRoleCreateRestagesAfterForeignBindingEpoch(t *testing.T) {
	for _, tc := range []struct {
		name, entry, check, message string
	}{
		{"gen1", "FROM kaname._authority_role_gen1_fence_v1(",
			"FROM kaname._authority_role_gen1_fence_v1(", "Gen1 role binding population differs from discovery"},
		{"full", "SELECT kaname.authority_protocol_enter_full_v3(",
			"SELECT kaname.authority_role_stage_epoch_lock(", "binding stage changed"},
		{"full-local", "SELECT kaname.authority_protocol_enter_full_v3(",
			"SELECT kaname.authority_role_stage_epoch_lock(", "binding stage changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := delegationUCFixture(t)
			r := w.r
			groupCreationOwner(t, r, lifecycleOwner(r))
			local := tc.name == "full-local"
			tier := &iamv1.DefinitionTier{TierType: "iam.account", TierId: r.a}
			changedAccount := r.b
			if local {
				// A project role avoids the account role's cluster ancestor census.
				project := seedMetadataActualProject(t, r, "binding-epoch-retry")
				tier = &iamv1.DefinitionTier{TierType: "iam.project", TierId: string(project.ID)}
				changedAccount = r.a
			}
			seat, _, _ := roleActorFiniteLogin(t, r)
			barrier := &roleBindingEpochTrace{
				stageQueryBarrier: stageBarrier(t, tc.entry),
				first:             make(chan roleBindingEpochConflict, 1), resume: make(chan struct{}),
			}
			cfg := seat.Config()
			cfg.ConnConfig.Tracer = barrier
			observed, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(observed.Close)
			defer barrier.releaseStage()
			defer func() {
				select {
				case <-barrier.resume:
				default:
					close(barrier.resume)
				}
			}()

			ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
			require.NoError(t, err)
			public := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(r.repo, ops, w.source),
				roleapp.NewUpdateRoleUseCase(r.repo, ops, w.source), nil, nil, nil)
			full := tc.name != "gen1"
			if full {
				runtime, _ := fullContractActivate(t, r)
				public.WithRoleAuthorityWriter(groupCreationRoleWriters(t, r, runtime, observed))
			} else {
				installRoleOutputAuthorityCommand(t, r)
				base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(observed, nil), r.bundle)
				require.NoError(t, err)
				command, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
				require.NoError(t, err)
				public.WithRoleMutationCommand(command)
			}

			before := readRoleBindingEpochs(t, r, changedAccount)
			foreignBefore := readRoleBindingEpochs(t, r, r.b).revision
			caller := globalOperationLogin(t, r.ctx, r.admin, r.runtime, w.owner, "ar304")
			request := &iamv1.CreateRoleRequest{
				Name:           "aa07_binding_epoch_retry",
				DefinitionTier: tier,
				Rules:          []*iamv1.Rule{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}},
			}
			operation, err := public.Create(caller, request)
			require.NoError(t, err)
			var meta iamv1.CreateRoleMetadata
			require.NoError(t, operation.GetMetadata().UnmarshalTo(&meta))

			stageWait(t, r, barrier.reached)
			stageAssertBeforeEntry(t, r, barrier.stageQueryBarrier)
			require.EqualValues(t, 1, barrier.snapshots.Load())
			first := roleBindingEpochWriter(t, r, full, changedAccount)
			require.NoError(t, first.Commit(r.ctx))
			barrier.releaseStage()
			select {
			case conflict := <-barrier.first:
				require.Contains(t, conflict.query, tc.check)
				require.Equal(t, tc.message, conflict.message)
				if local {
					require.Equal(t, []string{r.a}, conflict.accounts)
				} else {
					require.Nil(t, conflict.accounts)
				}
			case <-r.ctx.Done():
				t.Fatal(r.ctx.Err())
			}

			want := before
			want.revision++
			require.Equal(t, want, readRoleBindingEpochs(t, r, changedAccount), "only the target binding epoch advanced")
			second := roleBindingEpochWriter(t, r, full, r.b)
			close(barrier.resume)
			if local {
				// The foreign transaction keeps its shared AUTH and its epoch
				// row locked until the role operation has completed.
				completed := awaitOperationWithin(t, r.ctx, ops, operation.GetId(), 5*time.Second)
				require.Nil(t, completed.Error)
				require.NotNil(t, completed.Response)
				require.True(t, barrier.rolledBack.Load())
				require.Zero(t, barrier.waitPID.Load(), "an account token does not require the global wait")
				require.EqualValues(t, 2, barrier.snapshots.Load())
				requireResourceOperationEffect(t, r, completed.ID, true)
				var exact bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
					(SELECT count(*)=1 FROM ONLY kaname.roles WHERE id=$1 AND project_id=$2 AND account_id IS NULL AND name=$3)
					AND (SELECT count(*)=1 FROM ONLY kaname.audit_outbox WHERE event_type='iam.role.created'
						AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$4)
					AND (SELECT count(*)=1 FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.role' AND object_id=$1)`,
					meta.GetRoleId(), tier.GetTierId(), request.GetName(), w.owner).Scan(&exact))
				require.True(t, exact, "the project role and its effects committed once")
				require.Equal(t, foreignBefore, readRoleBindingEpochs(t, r, r.b).revision)
				require.NoError(t, second.Commit(r.ctx))
				require.Equal(t, foreignBefore+1, readRoleBindingEpochs(t, r, r.b).revision)
				return
			}
			require.Eventually(t, func() bool {
				if barrier.waitPID.Load() == 0 {
					return false
				}
				var waiting bool
				err := r.admin.QueryRow(r.ctx, `SELECT $2::integer=ANY(pg_blocking_pids($1))`,
					barrier.waitPID.Load(), second.Conn().PgConn().PID()).Scan(&waiting)
				return err == nil && waiting
			}, 5*time.Second, 10*time.Millisecond, "the retry must queue behind the admitted foreign writer")
			require.True(t, barrier.rolledBack.Load(), "the first writer rolled back before the retry")
			require.True(t, barrier.waitIdle.Load(), "the wait must start on an idle backend")
			require.EqualValues(t, 1, barrier.snapshots.Load(), "the second snapshot has not started")
			require.NoError(t, second.Commit(r.ctx))

			completed := awaitOperation(t, r.ctx, ops, operation.GetId())
			require.Nil(t, completed.Error)
			require.NotNil(t, completed.Response)
			require.EqualValues(t, 2, barrier.snapshots.Load())
			requireResourceOperationEffect(t, r, completed.ID, true)
			requireRoleQueueEffects(t, w, meta.GetRoleId(), request.GetName(), 1)
			require.Equal(t, want.revision+1, readRoleBindingEpochs(t, r, r.b).revision)
		})
	}
}

type roleBindingEpochWitness struct {
	policy, other string
	revision      int64
}

func readRoleBindingEpochs(t *testing.T, r protocolRig, account string) (w roleBindingEpochWitness) {
	t.Helper()
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT jsonb_agg(to_jsonb(p) ORDER BY key)::text FROM ONLY kaname.authority_policy_epoch p),
		(SELECT jsonb_agg(to_jsonb(b) ORDER BY scope)::text FROM ONLY kaname.authority_binding_epoch b WHERE scope<>$1),
		(SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=$1)`, account).Scan(&w.policy, &w.other, &w.revision))
	return w
}

func roleBindingEpochWriter(t *testing.T, r protocolRig, full bool, account string) pgx.Tx {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	if full {
		id := r.bundle.Identity()
		_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_enter_typed_v3('accounts',ARRAY[$1::text],
			jsonb_build_array(jsonb_build_object('kind','account','id',$1::text)),
			'group',$2,$3,$4,'participant')`, account, id.ModelID, id.CatalogID, id.ProjectorVersion)
		require.NoError(t, err)
	} else {
		r.enter(t, tx, r.intent(account), "participant")
	}
	// Inject only the account's binding epoch transition after real admission.
	tag, err := tx.Exec(r.ctx, `UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=$1`, account)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	return tx
}
