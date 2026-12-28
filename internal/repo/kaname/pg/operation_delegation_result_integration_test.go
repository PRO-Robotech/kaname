// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	gdapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/grant_delegation"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestGrantDelegationUpdateOperationTypedResultAfterCommit(t *testing.T) {
	for _, route := range []string{"legacy", "configured"} {
		for _, mode := range []string{"expansion", "no-op"} {
			t.Run(route+"/"+mode, func(t *testing.T) {
				world := delegationUCFixture(t)
				world.r = bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.r.ctx))
				r := world.r
				id := world.create(t, world.owner, false)
				ctx := declarerCtx(r.ctx, world.owner)
				var version int
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
				require.Equal(t, 16, version/10000)

				reader, err := r.repo.Reader(ctx)
				require.NoError(t, err)
				row, err := reader.AccessBindings().GrantDelegations().Get(ctx, domain.GrantDelegationID(id))
				require.NoError(t, reader.Rollback(ctx))
				require.NoError(t, err)
				want, err := gdapp.ToProto(row)
				require.NoError(t, err)
				input := gdapp.UpdateInput{GrantDelegationID: id, SubjectTypes: []string{"SUBJECT_TYPE_SERVICE_ACCOUNT"}, UpdateMask: []string{"subject_types"}}
				wantAudit := delegationAuditCount(t, r, id)
				if mode == "expansion" {
					input.SubjectTypes = append(input.SubjectTypes, "SUBJECT_TYPE_USER")
					want.SubjectTypes = append(want.SubjectTypes, iamv1.SubjectType_SUBJECT_TYPE_USER)
					wantAudit++
				}

				loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
				release := sync.OnceFunc(func() { close(loss.release) })
				defer release()
				var next atomic.Pointer[operationExecutionReplyLoss]
				var attempts, commits, confirmations atomic.Int32
				writerCfg := r.runtime.Config()
				writerCfg.ConnConfig.Tracer = secretSweepTraceFunc(func(ctx context.Context, data pgx.TraceQueryStartData) {
					if _, worker := shared.OperationExecutionFromContext(ctx); !worker {
						return
					}
					if strings.Contains(data.SQL, "FROM kaname.grant_delegations WHERE id = $1 FOR UPDATE") {
						attempts.Add(1)
					}
					if strings.EqualFold(data.SQL, "commit") && commits.Add(1) == 1 {
						next.Store(loss)
					}
				})
				dial := writerCfg.ConnConfig.DialFunc
				writerCfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := dial(ctx, network, address)
					if err != nil {
						return nil, err
					}
					return operationExecutionFaultConn{Conn: conn, next: &next}, nil
				}
				writer := kanamepg.New(openSecretSweepReplica(t, writerCfg), nil)
				opsCfg := r.runtime.Config()
				opsCfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
					if strings.Contains(data.SQL, "o.response_type=$3 AND p.singleton") {
						confirmations.Add(1)
					}
				})
				executor := r
				executor.runtime = openSecretSweepReplica(t, opsCfg)
				ops := bindingOperationRepo(t, executor)
				observer := bindingOperationRepo(t, r)
				update := gdapp.NewUpdateGrantDelegationUseCase(writer, ops, world.source).WithRelationStore(world.door, nil)
				if route == "configured" {
					participant, err := kanamepg.NewGrantDelegationParticipant(ctx, writer, r.bundle)
					require.NoError(t, err)
					update.WithAuthorityWriter(participant)
				}
				op, err := update.Execute(ctx, input)
				require.NoError(t, err)
				select {
				case <-loss.reached:
				case <-ctx.Done():
					t.Fatal("worker did not reach the COMMIT response")
				}

				// A separate connection observes the committed effect while the
				// worker is still waiting for the COMMIT reply.
				require.Eventually(t, func() bool {
					var applied bool
					err := r.admin.QueryRow(ctx, `SELECT coalesce(execution_effect='applied',false)
						FROM ONLY kaname.operations WHERE id=$1`, op.ID).Scan(&applied)
					return err == nil && applied
				}, 5*time.Second, 10*time.Millisecond)
				stored, err := observer.Get(ctx, op.ID)
				require.NoError(t, err)
				require.True(t, stored.Done)
				require.Nil(t, stored.Error)
				require.True(t, proto.Equal(op.Metadata, stored.Metadata))
				var got iamv1.GrantDelegation
				require.NoError(t, stored.Response.UnmarshalTo(&got))
				require.True(t, proto.Equal(want, &got), "want %s, got %s", want, &got)
				var mutationCommitted, auditCommitted bool
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT o.xmin=g.xmin, EXISTS (
						SELECT FROM ONLY kaname.audit_outbox a WHERE a.xmin=o.xmin
						AND a.event_type='iam.grant_delegation.updated' AND a.event_payload->>'delegation_id'=g.id)
					FROM ONLY kaname.operations o, ONLY kaname.grant_delegations g WHERE o.id=$1 AND g.id=$2`, op.ID, id).
					Scan(&mutationCommitted, &auditCommitted))
				require.Equal(t, mode == "expansion", mutationCommitted)
				require.Equal(t, mode == "expansion", auditCommitted)
				require.Equal(t, wantAudit, delegationAuditCount(t, r, id))
				require.Zero(t, confirmations.Load())

				release()
				require.NoError(t, operations.Wait(ctx))
				require.EqualValues(t, 1, confirmations.Load(), "worker must confirm the original typed result on primary")
				require.EqualValues(t, 1, attempts.Load(), "an unknown COMMIT must not rerun Update")
				require.EqualValues(t, 1, commits.Load())
				again, err := observer.Get(ctx, op.ID)
				require.NoError(t, err)
				require.True(t, proto.Equal(shared.OperationToProto(stored), shared.OperationToProto(again)))
				require.Equal(t, wantAudit, delegationAuditCount(t, r, id))
			})
		}
	}
}
