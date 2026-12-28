// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type operationCancelCommitObservedRepo struct {
	operations.Repo
	operations.OwnedOperationRepo
	cancelCode atomic.Int32
}

func (r *operationCancelCommitObservedRepo) CancelOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	reply, err := r.OwnedOperationRepo.CancelOwned(ctx, id, owner)
	r.cancelCode.Store(int32(status.Code(err)))
	return reply, err
}

func TestOperationCancelOwnedCommitConfirmation(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	ctx, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	setOperationRecoveryGate(t, ctx, owner, false)
	role := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	_, err := owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+role)
	require.NoError(t, err)
	logins := twoOperationLogins(t, owner)
	author := logins.presented(t, logins.first)
	rpcCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+logins.first.at.Token))
	const project = "prj00000000000000019"
	_, err = owner.Exec(ctx, `INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'test-cancel-commit')`, project, string(logins.a))
	require.NoError(t, err)

	peer := operationRecoveryRepo(t, openSecretSweepReplica(t, runtime.Config()))
	newClient := func(t *testing.T, repo operations.Repo) (operationpb.OperationServiceClient, *operationCancelCommitObservedRepo) {
		t.Helper()
		owned, ok := operations.AsOwned(repo)
		require.True(t, ok)
		observed := &operationCancelCommitObservedRepo{Repo: repo, OwnedOperationRepo: owned}
		conn, _ := operationWireReader(t, logins, observed, nil)
		return operationpb.NewOperationServiceClient(conn), observed
	}
	peerClient, peerObserved := newClient(t, peer.PublicReads())
	admit := func(t *testing.T) string {
		t.Helper()
		op := operationFor(t, author, &iamv1.UpdateProjectMetadata{ProjectId: project, AccountId: string(logins.a)})
		require.NoError(t, peer.Create(author, op))
		return op.ID
	}
	cancel := func(client operationpb.OperationServiceClient, id string) (*operationpb.Operation, error) {
		return client.Cancel(rpcCtx, &operationpb.CancelOperationRequest{OperationId: id})
	}
	startCancel := func(t *testing.T, pool *pgxpool.Pool, id string) (<-chan operationExecutionOutcome[*operationpb.Operation], *operationCancelCommitObservedRepo) {
		t.Helper()
		client, observed := newClient(t, operationRecoveryRepo(t, pool).PublicReads())
		return asyncOperationExecution(func() (*operationpb.Operation, error) {
			return cancel(client, id)
		}), observed
	}
	readVersion := func(t *testing.T, id string, done bool) string {
		t.Helper()
		var version string
		var matches bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT ROW(tableoid,xmin,ctid)::text,
			done=$2 AND execution_effect IS NULL AND execution_review IS NULL AND error_details IS NULL
			AND response_type IS NULL AND response_data IS NULL
			AND CASE WHEN $2 THEN error_code=1 AND error_message='operation cancelled'
			         ELSE error_code IS NULL AND error_message IS NULL END
			FROM ONLY kaname.operations WHERE id=$1`, id, done).Scan(&version, &matches))
		require.True(t, matches)
		return version
	}
	requireCanceled := func(t *testing.T, id string, reply *operationpb.Operation, err error) {
		t.Helper()
		require.NoError(t, err)
		require.Equal(t, id, reply.GetId())
		require.True(t, reply.GetDone())
		require.EqualValues(t, codes.Canceled, reply.GetError().GetCode())
		require.Nil(t, reply.GetResponse())
	}
	requireCancelFailure := func(t *testing.T, observed *operationCancelCommitObservedRepo, reply *operationpb.Operation, err error) {
		t.Helper()
		require.Nil(t, reply)
		require.Equal(t, codes.Unavailable, codes.Code(observed.cancelCode.Load()))
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.Equal(t, "operation cancellation unavailable", status.Convert(err).Message())
	}

	t.Run("confirmed-rollback", func(t *testing.T) {
		id := admit(t)
		before := readVersion(t, id, false)
		_, err := owner.Exec(ctx, `CREATE FUNCTION kaname.reject_fixture_cancel_commit() RETURNS trigger
			LANGUAGE plpgsql AS $$ BEGIN
			  RAISE EXCEPTION 'synthetic cancellation commit refusal' USING ERRCODE='23514';
			END $$;
			CREATE CONSTRAINT TRIGGER reject_fixture_cancel_commit AFTER UPDATE ON kaname.operations
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code=1)
			EXECUTE FUNCTION kaname.reject_fixture_cancel_commit()`)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := owner.Exec(ctx, `DROP TRIGGER reject_fixture_cancel_commit ON kaname.operations;
				DROP FUNCTION kaname.reject_fixture_cancel_commit()`)
			require.NoError(t, err)
		})
		reply, err := cancel(peerClient, id)
		requireCancelFailure(t, peerObserved, reply, err)
		require.Equal(t, before, readVersion(t, id, false))
	})

	t.Run("disconnect-before-commit-and-another-replica-cancels", func(t *testing.T) {
		id := admit(t)
		before := readVersion(t, id, false)
		reached, release := make(chan struct{}), make(chan struct{})
		enter := sync.OnceFunc(func() { close(reached) })
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		cfg := runtime.Config()
		cfg.MinConns, cfg.MinIdleConns = 0, 0
		cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(ctx context.Context, data pgx.TraceQueryStartData) {
			if strings.EqualFold(data.SQL, "commit") {
				enter()
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
		})
		first := openSecretSweepReplica(t, cfg)
		var pid int32
		require.NoError(t, first.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid))
		pending, observed := startCancel(t, first, id)
		select {
		case <-reached:
		case <-ctx.Done():
			t.Fatal("first replica did not reach COMMIT")
		}
		require.Equal(t, before, readVersion(t, id, false))
		var terminated bool
		require.NoError(t, owner.QueryRow(ctx, "SELECT pg_terminate_backend($1,5000)", pid).Scan(&terminated))
		require.True(t, terminated)
		require.Equal(t, before, readVersion(t, id, false))
		reply, err := cancel(peerClient, id)
		requireCanceled(t, id, reply, err)
		version := readVersion(t, id, true)
		unblock()
		got := awaitOperationExecution(t, ctx, pending)
		requireCancelFailure(t, observed, got.value, got.err)
		require.EqualValues(t, 2, first.Stat().NewConnsCount())
		require.Equal(t, version, readVersion(t, id, true))
		requireCancelConnectionReturned(t, first)
		require.NoError(t, first.Ping(ctx))
	})

	for _, tc := range []struct {
		name            string
		afterCommit     string
		argument        string
		confirm         bool
		unavailable     bool
		alreadyCanceled bool
	}{
		{name: "committed", confirm: true},
		{name: "identical-operation-rewrite", afterCommit: `UPDATE ONLY kaname.operations SET modified_at=modified_at WHERE id=$1`},
		{name: "identical-admission-rewrite", afterCommit: `UPDATE ONLY kaname.operation_admissions SET issued_at=issued_at WHERE operation_id=$1`},
		{name: "new-approved-epoch", afterCommit: `UPDATE ONLY kaname.delivery_protocol p
			SET operation_epoch=next.epoch,operation_approved_epoch=next.epoch FROM (SELECT gen_random_uuid() AS epoch) next
			WHERE p.singleton AND EXISTS (SELECT FROM ONLY kaname.operations WHERE id=$1 AND execution_epoch=p.operation_epoch)`},
		{name: "new-attachment", afterCommit: `UPDATE ONLY kaname.delivery_protocol p
			SET operation_attachment=CASE operation_attachment WHEN repeat('b',64) THEN repeat('c',64) ELSE repeat('b',64) END
			WHERE p.singleton AND EXISTS (SELECT FROM ONLY kaname.operations WHERE id=$1 AND execution_epoch=p.operation_epoch)`},
		{name: "verification-unavailable", unavailable: true},
		{name: "already-canceled", alreadyCanceled: true},
		{name: "owner-session-ended", argument: logins.first.ctx.SessionID, afterCommit: `UPDATE ONLY kaname.human_sessions
			SET ended_at=statement_timestamp(),ended_reason='logout' WHERE id=$1 AND ended_at IS NULL`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := admit(t)
			if tc.alreadyCanceled {
				reply, err := cancel(peerClient, id)
				requireCanceled(t, id, reply, err)
			}
			before := readVersion(t, id, tc.alreadyCanceled)
			cfg := runtime.Config()
			cfg.MinConns, cfg.MinIdleConns = 0, 0
			cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
			release := make(chan struct{})
			releaseReply := sync.OnceFunc(func() { close(release) })
			defer releaseReply()
			var drop, blockConnection atomic.Bool
			var commits, confirmationReads atomic.Int32
			beforeConnect := cfg.BeforeConnect
			cfg.BeforeConnect = func(ctx context.Context, config *pgx.ConnConfig) error {
				if blockConnection.Load() {
					return errors.New("synthetic confirmation connection failure")
				}
				if beforeConnect != nil {
					return beforeConnect(ctx, config)
				}
				return nil
			}
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return secretSweepLostReplyConn{Conn: conn, drop: &drop, release: release}, nil
			}
			cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
				if strings.EqualFold(data.SQL, "commit") && commits.Add(1) == 1 {
					drop.Store(true)
				}
				if commits.Load() > 0 && strings.Contains(data.SQL, "pg_catalog.pg_xact_status") {
					confirmationReads.Add(1)
				}
			})
			first := openSecretSweepReplica(t, cfg)
			pending, observed := startCancel(t, first, id)
			require.Eventually(t, func() bool {
				var done bool
				err := owner.QueryRow(ctx, "SELECT done FROM ONLY kaname.operations WHERE id=$1", id).Scan(&done)
				return err == nil && done && commits.Load() == 1
			}, 6*time.Second, 10*time.Millisecond)
			if tc.afterCommit != "" {
				argument := tc.argument
				if argument == "" {
					argument = id
				}
				tag, err := owner.Exec(ctx, tc.afterCommit, argument)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			version := readVersion(t, id, true)
			if tc.alreadyCanceled {
				require.Equal(t, before, version)
			}
			blockConnection.Store(tc.unavailable)
			releaseReply()
			got := awaitOperationExecution(t, ctx, pending)
			if tc.confirm {
				requireCanceled(t, id, got.value, got.err)
				require.Equal(t, codes.OK, codes.Code(observed.cancelCode.Load()))
				reply, err := cancel(peerClient, id)
				requireCanceled(t, id, reply, err)
			} else {
				requireCancelFailure(t, observed, got.value, got.err)
			}
			if tc.alreadyCanceled {
				require.EqualValues(t, 1, first.Stat().NewConnsCount())
			} else {
				require.EqualValues(t, 2, first.Stat().NewConnsCount())
			}
			if tc.alreadyCanceled || tc.unavailable {
				require.Zero(t, confirmationReads.Load())
			} else {
				require.EqualValues(t, 1, confirmationReads.Load())
			}
			require.EqualValues(t, 1, commits.Load())
			require.Equal(t, version, readVersion(t, id, true))
			requireCancelConnectionReturned(t, first)
			blockConnection.Store(false)
			require.NoError(t, first.Ping(ctx))
		})
	}
}

func requireCancelConnectionReturned(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	// On a broken COMMIT connection pgxpool releases the slot through
	// puddle.Resource.Destroy, which completes asynchronously.
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, 3*time.Second, 10*time.Millisecond)
}
