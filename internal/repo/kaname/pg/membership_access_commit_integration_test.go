// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type membershipCommitTraceKind int

const (
	membershipFinishQuery membershipCommitTraceKind = iota + 1
	membershipCommitQuery
)

type membershipCommitTraceKey struct{}

type membershipCommitTrace struct {
	armed   atomic.Bool
	staged  atomic.Bool
	held    atomic.Bool
	arrived chan struct{}
	release chan struct{}
	result  chan error
}

func (trace *membershipCommitTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if trace.armed.Load() && len(q.Args) > 1 && strings.HasPrefix(q.SQL, "SELECT outcome,receipt,finished,failure FROM kaname.membership_access_finish(") {
		if audit, ok := q.Args[1].(*string); ok && audit != nil {
			return context.WithValue(ctx, membershipCommitTraceKey{}, membershipFinishQuery)
		}
	}
	if strings.EqualFold(strings.TrimSpace(q.SQL), "commit") && trace.staged.Swap(false) && trace.held.CompareAndSwap(false, true) {
		close(trace.arrived)
		select {
		case <-trace.release:
		case <-ctx.Done():
		}
		return context.WithValue(ctx, membershipCommitTraceKey{}, membershipCommitQuery)
	}
	return ctx
}

func (trace *membershipCommitTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	switch ctx.Value(membershipCommitTraceKey{}) {
	case membershipFinishQuery:
		trace.staged.Store(q.Err == nil)
	case membershipCommitQuery:
		trace.result <- q.Err
	}
}

func TestMembershipAccessExpiresInsideCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, tc := range []struct {
		name, sqlState, constraint string
		resume                     bool
	}{
		{name: "gen1_suspend_issuance", sqlState: "42501", constraint: "membership_access_login"},
		{name: "published_full_resume_authority", sqlState: "40001", constraint: "membership_access_window", resume: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace := &membershipCommitTrace{arrived: make(chan struct{}), release: make(chan struct{}), result: make(chan error, 1)}
			release := sync.OnceFunc(func() { close(trace.release) })
			defer release()
			var independent context.Context
			var authorityLifetime time.Duration
			if tc.resume {
				authorityLifetime = 15 * time.Second
			}
			r, control, login, change := membershipCommandFixtureWithTrace(t, tc.resume, func(r protocolRig, logins operationLogins, target domain.UserID) {
				sevenCRUDSystemRelation(t, r, string(target), "account", r.a, "viewer")
				scene := ceremonyScene(t, r.ctx, r.admin, "mcm01")
				var operator domain.UserID
				independent, operator = membershipCommandLogin(t, r, logins, scene, "mcm02", 0x4841)
				grantMembershipFixturePlatform(t, r, operator, 0)
			}, trace, authorityLifetime)
			if tc.resume {
				pin, ok := authzsnapshot.FromContext(login)
				require.True(t, ok)
				var err error
				independent, err = authzsnapshot.WithContext(independent, pin)
				require.NoError(t, err)
				paused, err := control.ChangeMembershipAccess(login, change)
				require.NoError(t, err)
				require.True(t, paused.Done)
				require.Nil(t, paused.Error)
				change.Reason, change.ExpectedRevision, change.Key = domain.ResumeAfterAbuse, 1, ids.NewID("req")
			}

			cmd, err := control.AdmitMembershipForTest(login, change)
			require.NoError(t, err)
			applied := int(change.ExpectedRevision)
			membershipCommandCounts(t, r, applied+1, applied)
			var deadline time.Time
			if tc.resume {
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT g.granted_until FROM ONLY kaname.cluster_admin_grants g
 JOIN ONLY kaname.human_sessions s ON g.subject_type='user' AND g.subject_id=s.user_id
 WHERE s.id=$1 AND g.cluster_id=$2`, cmd.Session(), domain.ClusterSingletonID).Scan(&deadline))
			} else {
				jti, ok := callerorigin.CredentialIDFrom(login)
				require.True(t, ok)
				require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.access_tokens
 SET expires_at=clock_timestamp()+interval '10 seconds' WHERE jti=$1 RETURNING expires_at`, jti).Scan(&deadline))
			}

			type outcome struct {
				receipt *operations.Operation
				err     error
			}
			completed := make(chan outcome, 1)
			workerDone := make(chan struct{})
			defer func() {
				release()
				select {
				case <-workerDone:
				case <-time.After(35 * time.Second):
					t.Error("membership worker did not leave the COMMIT barrier")
				}
			}()
			trace.armed.Store(true)
			go func() {
				defer close(workerDone)
				receipt, err := cmd.Complete(login)
				completed <- outcome{receipt: receipt, err: err}
			}()
			select {
			case <-trace.arrived:
			case result := <-completed:
				t.Fatalf("worker completed before COMMIT barrier: %v, %v", result.receipt, result.err)
			case <-time.After(8 * time.Second):
				t.Fatal("worker never reached COMMIT after the successful finish call")
			}

			var beforeDeadline bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT clock_timestamp()<$1::timestamptz`, deadline).Scan(&beforeDeadline))
			require.True(t, beforeDeadline, "the writer must reach COMMIT while the original authority is live")
			pending, err := operations.NewRepo(r.runtime, "kaname").Get(r.ctx, cmd.OperationID())
			require.NoError(t, err)
			require.False(t, pending.Done)
			require.Nil(t, pending.Response)
			membershipCommandCounts(t, r, applied+1, applied)
			_, err = r.admin.Exec(r.ctx, `SELECT pg_sleep(greatest(0,
 extract(epoch FROM ($1::timestamptz+interval '1 millisecond'-clock_timestamp())))::double precision)`, deadline)
			require.NoError(t, err)
			release()
			select {
			case err := <-trace.result:
				var rejected *pgconn.PgError
				require.ErrorAs(t, err, &rejected)
				require.Equal(t, tc.sqlState, rejected.Code)
				require.Equal(t, tc.constraint, rejected.ConstraintName)
			case <-time.After(5 * time.Second):
				t.Fatal("did not observe PostgreSQL's COMMIT result")
			}
			select {
			case result := <-completed:
				require.NoError(t, result.err)
				require.NotNil(t, result.receipt)
				require.True(t, result.receipt.Done)
				require.Equal(t, cmd.OperationID(), result.receipt.ID)
				require.Equal(t, int32(codes.PermissionDenied), result.receipt.Error.GetCode())
				require.Nil(t, result.receipt.Response)
			case <-time.After(8 * time.Second):
				t.Fatal("worker did not settle the refused operation")
			}
			membershipCommandCounts(t, r, applied+1, applied)

			change.Key = ids.NewID("req")
			success, err := control.ChangeMembershipAccess(independent, change)
			require.NoError(t, err)
			require.True(t, success.Done)
			require.Nil(t, success.Error)
			membershipCommandCounts(t, r, applied+2, applied+1)
		})
	}
}
