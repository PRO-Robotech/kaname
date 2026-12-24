// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// Keep the production Full executor, its complete body and the same SQL
// transaction. Only pause the second open or the call to the actual Commit.
type observedChildFactory struct {
	*pg.CRUDWriters
	attempts   atomic.Int32
	pauseRetry bool
	arrived    chan struct{}
	release    chan struct{}
}

func (f *observedChildFactory) wait(ctx context.Context) error {
	select {
	case f.arrived <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-f.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (f *observedChildFactory) ProjectCreateWriter(ctx context.Context, target domain.Project, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if f.attempts.Add(1) == 2 && f.pauseRetry {
		if err := f.wait(ctx); err != nil {
			return nil, err
		}
	}
	w, err := f.CRUDWriters.ProjectCreateWriter(ctx, target, actor)
	if err != nil || f.pauseRetry {
		return w, err
	}
	return &observedChildCommit{SemanticAuthorityWriter: w, f: f}, nil
}

type observedChildCommit struct {
	kaname.SemanticAuthorityWriter
	f *observedChildFactory
}

func (w *observedChildCommit) Commit(ctx context.Context) error {
	if err := w.f.wait(ctx); err != nil {
		return err
	}
	return w.SemanticAuthorityWriter.Commit(ctx)
}

func TestOperationTarget_FullChildCreationLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, mode := range []string{"expires_before_commit", "retry_on_concurrent_change"} {
		t.Run(mode, func(t *testing.T) {
			w := sevenCRUDPublicFixture(t, "project.create", "")
			ctx := w.ctx
			ops, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
			require.NoError(t, err)
			f := &observedChildFactory{CRUDWriters: w.factory, pauseRetry: mode == "retry_on_concurrent_change", arrived: make(chan struct{}, 1), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(f.release) })
			defer release()
			s := hsSession(domain.UserID(w.owner), ceremonyPad("ccf01"), time.Now().UTC().Add(-time.Minute))
			s.OperationScope = domain.OperationScope{Global: true}
			if !f.pauseRetry {
				s.ExpiresAt = time.Now().UTC().Add(6 * time.Second)
			}
			login := edgecredential.From(forwardCreationSession(t, ctx, w.r.admin, s, "1"))
			before := sevenCRUDSnapshot(t, w)
			var unlock func()
			if f.pauseRetry {
				tx, e := w.r.admin.Begin(ctx)
				require.NoError(t, e)
				defer func() { _ = tx.Rollback(context.Background()) }()
				_, e = tx.Exec(ctx, `SELECT FROM ONLY kaname.human_sessions WHERE id=$1 FOR UPDATE`, s.ID)
				require.NoError(t, e)
				unlock = func() { require.NoError(t, tx.Rollback(ctx)) }
			}
			pending, err := project.NewCreateProjectUseCase(w.full, ops).WithProjectCreateWriter(f).Execute(login, w.project)
			require.NoError(t, err)
			select {
			case <-f.arrived:
			case <-time.After(10 * time.Second):
				release()
				result := awaitOperation(t, ctx, ops, pending.ID)
				t.Fatalf("Full writer never reached barrier (attempts %d, outcome %v)", f.attempts.Load(), result.Error)
			}
			if f.pauseRetry {
				unlock()
			} else {
				var live bool
				require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, s.ExpiresAt).Scan(&live))
				require.True(t, live)
				require.Eventually(t, func() bool {
					var expired bool
					return w.r.admin.QueryRow(ctx, `SELECT clock_timestamp()>=$1::timestamptz`, s.ExpiresAt).Scan(&expired) == nil && expired
				}, 10*time.Second, 50*time.Millisecond)
			}
			release()
			result := awaitOperation(t, ctx, ops, pending.ID)
			if f.pauseRetry {
				require.EqualValues(t, 2, f.attempts.Load())
				require.Nil(t, result.Error)
				require.NotNil(t, result.Response)
				assertProjectCreationHistory(t, w, login, ops, pending)
				return
			}
			require.EqualValues(t, 1, f.attempts.Load())
			require.EqualValues(t, codes.PermissionDenied, result.Error.GetCode(), "%v", result.Error)
			require.Nil(t, result.Response)
			require.Equal(t, before, sevenCRUDSnapshot(t, w))
			var provisional bool
			require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT target_generation IS NULL AND write_proof IS NOT NULL
      FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, pending.ID).Scan(&provisional))
			require.True(t, provisional)
		})
	}
}
