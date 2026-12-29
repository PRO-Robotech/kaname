// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

const deliveryDownFirstApplication = "kaname-delivery-rollback-down-first"

func testDeliveryRollbackDownFirst(t *testing.T, adminDSN string, ownerURL, runtimeURL url.URL, snapshot func(*testing.T) func()) {
	t.Helper()
	ctx := t.Context()
	admin := managedUpTestConn(t, adminDSN)
	var major int
	require.NoError(t, admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer/10000").Scan(&major))
	require.Equal(t, 16, major)
	seedLiveTransferCommitFixtures(t, ctx, admin)

	// The sequence records the exact first DDL's start and end even when
	// the migration transaction rolls back.
	managedUpTestExec(t, admin, `
CREATE SEQUENCE public.delivery_rollback_down_first_events;
CREATE FUNCTION public.delivery_rollback_down_first_probe() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $probe$
BEGIN
    IF current_setting('application_name') <> 'kaname-delivery-rollback-down-first' THEN
        RETURN;
    END IF;

    CASE nextval('public.delivery_rollback_down_first_events')
      WHEN 1 THEN
        IF TG_EVENT = 'ddl_command_start' THEN
            PERFORM pg_advisory_xact_lock(1288,85);
            RETURN;
        END IF;
      WHEN 2 THEN
        IF TG_EVENT = 'ddl_command_end' THEN
            IF TG_TAG = 'DROP FUNCTION' THEN
                IF EXISTS (SELECT FROM ONLY public.goose_db_version WHERE version_id=20261229001342 AND is_applied) THEN
                    IF to_regprocedure('kaname.authority_binding_stage_capture_target_project_v1(jsonb,text[],jsonb,integer,integer)') IS NULL
                       AND to_regprocedure('kaname._authority_binding_stage_target_project_coordinates_v1(jsonb,jsonb,jsonb,integer)') IS NOT NULL
                       AND to_regprocedure('kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)') IS NOT NULL THEN
                        RETURN;
                    END IF;
                ELSIF EXISTS (SELECT FROM ONLY public.goose_db_version WHERE version_id=20261228044338 AND is_applied) THEN
                    IF to_regprocedure('kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)') IS NULL
                       AND to_regprocedure('kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)') IS NOT NULL
                       AND to_regprocedure('kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)') IS NOT NULL THEN
                        RETURN;
                    END IF;
                ELSIF EXISTS (SELECT FROM ONLY public.goose_db_version WHERE version_id=20261228044335 AND is_applied) THEN
                    IF to_regprocedure('kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)') IS NULL
                       AND to_regprocedure('kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer)') IS NOT NULL THEN
                        RETURN;
                    END IF;
                ELSIF to_regprocedure('kaname_reconcile._operation_bootstrap_origin_v1()') IS NULL THEN
                    RETURN;
                END IF;
            END IF;
            IF TG_TAG = 'CREATE FUNCTION' AND EXISTS (
                SELECT FROM pg_event_trigger_ddl_commands()
                WHERE objid='kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)'::regprocedure
            ) THEN
                RETURN;
            END IF;
        END IF;
      WHEN 3 THEN
        IF TG_EVENT = 'ddl_command_start' THEN
            RAISE EXCEPTION 'delivery rollback fixture refused second DDL' USING ERRCODE='P0001';
        END IF;
      ELSE NULL;
    END CASE;
    RAISE EXCEPTION 'delivery rollback fixture saw unexpected DDL order';
END
$probe$;
CREATE EVENT TRIGGER delivery_rollback_down_first_start
    ON ddl_command_start WHEN TAG IN ('CREATE FUNCTION','DROP FUNCTION','DROP TRIGGER')
    EXECUTE FUNCTION public.delivery_rollback_down_first_probe();
CREATE EVENT TRIGGER delivery_rollback_down_first_end
    ON ddl_command_end WHEN TAG IN ('CREATE FUNCTION','DROP FUNCTION','DROP TRIGGER')
    EXECUTE FUNCTION public.delivery_rollback_down_first_probe();`)
	defer func() {
		managedUpTestExec(t, admin, `
DROP EVENT TRIGGER delivery_rollback_down_first_end;
DROP EVENT TRIGGER delivery_rollback_down_first_start;
DROP FUNCTION public.delivery_rollback_down_first_probe();
DROP SEQUENCE public.delivery_rollback_down_first_events;`)
	}()
	probeURL := ownerURL
	params := probeURL.Query()
	params.Set("application_name", deliveryDownFirstApplication)
	probeURL.RawQuery = params.Encode()

	principal := operations.Principal{Type: "user", ID: liveCommitUser}
	author := grpcsrv.WithTrustedPrincipal(operations.WithPrincipal(ctx, principal), principal, true)
	author = callerorigin.WithSessionID(author, liveCommitSession)
	metadata, err := anypb.New(&iamv1.BlockUserMetadata{UserId: liveCommitUser})
	require.NoError(t, err)
	newOperation := func(id string) operations.Operation {
		now := time.Now().UTC().Truncate(time.Microsecond)
		return operations.Operation{
			ID: id, Description: "synthetic rollback admission", Principal: principal,
			CreatedAt: now, ModifiedAt: now, Metadata: metadata,
		}
	}
	cli := func(t *testing.T, args ...string) {
		t.Helper()
		_, _, err := runCommandFS(t, migrations.FS, append(args, "--dsn", ownerURL.String()), nil)
		require.NoError(t, err)
	}
	for _, form := range []struct {
		name string
		head int64
		args []string
	}{
		{"grouped", providerReplacementVersion, []string{"down", "--target", "20261228044323"}},
		{"plain", operationExecutionVersion, []string{"down"}},
		{"grouped-211-to-208", bindingEmptyAccountVersion, []string{"down", "--target", "20261228044326"}},
		{"plain-212-to-211", bindingProjectProjectionVersion, []string{"down"}},
		{"grouped-212-to-208", bindingProjectProjectionVersion, []string{"down", "--target", "20261228044326"}},
		{"plain-213-to-212", bindingTargetProjectVersion, []string{"down"}},
		{"grouped-213-to-208", bindingTargetProjectVersion, []string{"down", "--target", "20261228044326"}},
	} {
		t.Run(form.name, func(t *testing.T) {
			switch form.head {
			case operationExecutionVersion:
				cli(t, "down", "--target", "20261228044326")
				defer cli(t, "up", "--target", "20261228044332")
			case bindingEmptyAccountVersion:
				cli(t, "up", "--target", "20261228044335")
				defer cli(t, "down", "--target", "20261228044332")
			case bindingProjectProjectionVersion:
				cli(t, "up", "--target", "20261228044338")
				defer cli(t, "down", "--target", "20261228044332")
			case bindingTargetProjectVersion:
				cli(t, "up", "--target", "20261229001342")
				defer cli(t, "down", "--target", "20261228044332")
			}
			var head int64
			require.NoError(t, admin.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version WHERE is_applied").Scan(&head))
			require.Equal(t, form.head, head)
			unchanged := snapshot(t)
			gate := managedUpTestConn(t, adminDSN)
			managedUpTestExec(t, gate, "ALTER SEQUENCE public.delivery_rollback_down_first_events RESTART")
			managedUpTestExec(t, gate, "SELECT pg_advisory_lock(1288,85)")
			// Closing this connection also releases the gate after a failed assertion.
			defer gate.Close(context.Background())

			openWriter := func() (*pg.OperationRepo, int32) {
				cfg, err := pgxpool.ParseConfig(runtimeURL.String())
				require.NoError(t, err)
				cfg.MaxConns = 1
				pool, err := pgxpool.NewWithConfig(ctx, cfg)
				require.NoError(t, err)
				t.Cleanup(pool.Close)
				var pid int32
				var role string
				var ordinary bool
				require.NoError(t, pool.QueryRow(ctx, `SELECT pg_backend_pid(), current_user,
    session_user=current_user AND d.datdba<>r.oid AND r.rolcanlogin
    AND NOT (r.rolinherit OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication)
FROM pg_database d CROSS JOIN pg_roles r
WHERE d.datname=current_database() AND r.rolname=current_user`).Scan(&pid, &role, &ordinary))
				require.Equal(t, runtimeURL.User.Username(), role)
				require.True(t, ordinary)
				repo := liveTransferTestRepo(t, pool)
				require.NoError(t, repo.RequireOperationAccountGate(ctx))
				return repo, pid
			}
			admitter, admitPID := openWriter()
			terminalWriter, terminalPID := openWriter()
			require.NotEqual(t, admitPID, terminalPID)
			settled := newOperation("rollback-settled-" + form.name)
			fresh := newOperation("rollback-admitted-" + form.name)
			require.NoError(t, admitter.Create(author, settled))
			attempt := terminalWriter.NewOperationExecution(settled.ID)
			claimed, err := attempt.ClaimForExecution(ctx, settled.ID)
			require.NoError(t, err)
			require.True(t, claimed)
			failure := &rpcstatus.Status{Code: int32(codes.Aborted), Message: "synthetic settled attempt"}
			require.NoError(t, attempt.MarkError(ctx, settled.ID, failure))
			image := func(t *testing.T, id string, done bool) string {
				t.Helper()
				var image string
				require.NoError(t, admin.QueryRow(ctx, `
SELECT md5(jsonb_build_array(o.xmin::text,to_jsonb(o),a.xmin::text,to_jsonb(a),
    (SELECT to_jsonb(f) FROM pg_proc f WHERE f.oid='kaname_reconcile._operation_bootstrap_origin_v1()'::regprocedure)
)::text)
FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
WHERE o.id=$1 AND o.done=$2`, id, done).Scan(&image))
				return image
			}
			before := image(t, settled.ID, true)

			request, cancel := context.WithTimeout(author, 2*time.Second)
			var workers sync.WaitGroup
			defer func() {
				cancel()
				workers.Wait()
			}()
			start := func(run func() error) <-chan error {
				result := make(chan error, 1)
				workers.Go(func() { result <- run() })
				return result
			}
			result := start(func() error {
				cmd := newRootCmd(migrations.FS)
				cmd.SetOut(io.Discard)
				cmd.SetErr(io.Discard)
				cmd.SetArgs(append(form.args, "--dsn", probeURL.String()))
				return cmd.ExecuteContext(request)
			})

			var downPID int32
			require.EventuallyWithT(t, func(check *assert.CollectT) {
				require.NoError(check, admin.QueryRow(ctx, `
SELECT COALESCE((
    SELECT w.pid FROM pg_locks w JOIN pg_stat_activity a ON a.pid=w.pid
    WHERE a.datname=current_database() AND a.application_name=$1
      AND w.locktype='advisory' AND w.classid=1288 AND w.objid=85 AND w.objsubid=2
      AND NOT w.granted AND $2::integer=ANY(pg_blocking_pids(w.pid))
), 0)`, deliveryDownFirstApplication, int32(gate.PgConn().PID())).Scan(&downPID))
				require.NotZero(check, downPID, "Down must wait at the start of its first DDL")
			}, time.Second, 10*time.Millisecond)

			admission := start(func() error { return admitter.Create(request, fresh) })
			// A pending operation would make Down refuse at preflight. Retry
			// the real worker transition for the just-settled attempt instead.
			terminal := start(func() error { return attempt.MarkError(request, settled.ID, failure) })
			require.EventuallyWithT(t, func(check *assert.CollectT) {
				var admissionBlockers, terminalBlockers []int32
				require.NoError(check, admin.QueryRow(ctx, `
SELECT pg_blocking_pids($1),pg_blocking_pids($2)`, admitPID, terminalPID).Scan(&admissionBlockers, &terminalBlockers))
				assert.Contains(check, admissionBlockers, downPID, "admission must wait for the Down backend")
				assert.Contains(check, terminalBlockers, downPID, "terminal write must wait for the Down backend")
			}, time.Second, 10*time.Millisecond)
			require.Empty(t, admission)
			require.Empty(t, terminal)
			managedUpTestExec(t, gate, "SELECT pg_advisory_unlock(1288,85)")

			await := func(result <-chan error) error {
				t.Helper()
				select {
				case err := <-result:
					return err
				case <-request.Done():
					t.Fatal("operation did not finish after the Down gate was released")
					return nil
				}
			}
			var refusal *pgconn.PgError
			require.ErrorAs(t, await(result), &refusal)
			require.Equal(t, "P0001", refusal.Code)
			require.Equal(t, "delivery rollback fixture refused second DDL", refusal.Message)
			var events int64
			require.NoError(t, admin.QueryRow(ctx, "SELECT last_value FROM public.delivery_rollback_down_first_events").Scan(&events))
			require.EqualValues(t, 3, events, "first DDL started and completed before the second was refused")
			require.NoError(t, await(admission))
			require.ErrorIs(t, await(terminal), operations.ErrAlreadyDone)
			require.Equal(t, before, image(t, settled.ID, true), "prior terminal result and admission are unchanged")
			unchanged()

			var admitted bool
			require.NoError(t, admin.QueryRow(ctx, `
SELECT NOT o.done AND o.description=$2 AND o.created_at=$3 AND o.metadata_data=$4
   AND a.xmin=o.xmin AND a.issued_at=o.created_at AND a.metadata_type=o.metadata_type
   AND a.principal_type=o.principal_type AND a.principal_type='user'
   AND a.principal_id=o.principal_id AND a.principal_id=$5
   AND a.target_type='iam.user' AND a.target_id=$5 AND a.target_generation IS NOT NULL
   AND (o.execution_instance,o.execution_epoch)=(p.operation_instance,p.operation_epoch)
FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
CROSS JOIN ONLY kaname.delivery_protocol p
WHERE o.id=$1 AND p.singleton`,
				fresh.ID, fresh.Description, fresh.CreatedAt, metadata.Value, principal.ID).Scan(&admitted))
			require.True(t, admitted, "the concurrent call committed its exact operation and admission receipt")
			// Reverse the order using the admission that just committed through
			// the current writer. Its row and receipt must survive a second Down
			// that now sees the debt before starting any DDL.
			t.Run("admission-first", func(t *testing.T) {
				intact := snapshot(t)
				pending := image(t, fresh.ID, false)
				_, _, err := runCommandFS(t, migrations.FS, append(form.args, "--dsn", probeURL.String()), nil)
				var blocked *pgconn.PgError
				require.ErrorAs(t, err, &blocked)
				require.Equal(t, "55000", blocked.Code)
				require.Equal(t, "resolve pending operations before rollback", blocked.Message)
				var after int64
				require.NoError(t, admin.QueryRow(ctx, "SELECT last_value FROM public.delivery_rollback_down_first_events").Scan(&after))
				require.Equal(t, events, after, "the pending operation must stop Down before the first DDL")
				intact()
				require.Equal(t, pending, image(t, fresh.ID, false))
				require.Equal(t, before, image(t, settled.ID, true))
			})
			finish := terminalWriter.NewOperationExecution(fresh.ID)
			claimed, err = finish.ClaimForExecution(ctx, fresh.ID)
			require.NoError(t, err)
			require.True(t, claimed)
			require.NoError(t, finish.MarkError(ctx, fresh.ID, failure))
			managedUpTestExec(t, admin, "DELETE FROM ONLY kaname.operations WHERE id IN ($1,$2)", fresh.ID, settled.ID)
		})
	}
}
