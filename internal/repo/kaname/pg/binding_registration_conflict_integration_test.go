// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type bindingRegistrationTrace struct {
	beforeEntry   chan chan struct{}
	registrations int
	epochErrors   []*pgconn.PgError
}

func (b *bindingRegistrationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT kaname.authority_protocol_enter_typed_v") && b.registrations > 0 {
		// The staged RR snapshot has committed. A registration on another
		// connection can commit before this publication enters its writer fence.
		b.registrations--
		resume := make(chan struct{})
		select {
		case b.beforeEntry <- resume:
		case <-ctx.Done():
			return ctx
		}
		select {
		case <-resume:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (b *bindingRegistrationTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40001" {
		b.epochErrors = append(b.epochErrors, pgErr)
	}
}

func TestBindingStageConvergesAfterConcurrentRegistrations(t *testing.T) {
	for _, pass := range []struct {
		name string
		run  func(*reconcile.Reconciler, context.Context, domain.AccessBindingID) error
	}{
		{"converge", (*reconcile.Reconciler).ConvergeBinding},
		{"sweep", (*reconcile.Reconciler).SweepBinding},
	} {
		t.Run(pass.name, func(t *testing.T) {
			w, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
			r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.r.ctx))
			store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
			registrar, _, _ := admissionRegistrar(t, r, store)
			register := func(attempt int) (domain.UserID, string) {
				t.Helper()
				out, err := registrar.Execute(r.ctx, registration.Input{
					Email:    fmt.Sprintf("stage-registration-%d@example.invalid", attempt),
					Password: "correct-horse-battery-staple-9",
				})
				require.NoError(t, store.err)
				require.NoError(t, err)
				require.NotEmpty(t, out.View.User.ID)
				var project string
				require.NoError(t, r.runtime.QueryRow(r.ctx, `
					SELECT p.id FROM kaname.projects p JOIN kaname.accounts a ON a.id=p.account_id
					WHERE a.id=$1 AND a.owner_user_id=$2 AND p.name='default'`,
					out.View.User.AccountID, out.View.User.ID).Scan(&project))
				return out.View.User.ID, project
			}
			user, ownProject := register(0)
			var id domain.AccessBindingID
			require.NoError(t, r.runtime.QueryRow(r.ctx, `
				SELECT id FROM kaname.access_bindings
				WHERE subject_id=$1 AND role_id=$2 AND resource_type='project' AND resource_id=$3 AND status='ACTIVE'`,
				user, domain.ClusterAdminRoleID, ownProject).Scan(&id))

			// Force the ordinary binding stage retry budget to be exhausted.
			const ordinaryAttempts = 3
			trace := &bindingRegistrationTrace{beforeEntry: make(chan chan struct{}), registrations: ordinaryAttempts}
			engine := bindingStageEngine(t, r, trace)
			ctx, cancel := context.WithCancel(r.ctx)
			finished := make(chan struct{})
			var runErr error
			t.Cleanup(func() {
				cancel()
				<-finished
			})
			go func() {
				defer close(finished)
				runErr = pass.run(engine, ctx, id)
			}()

			members := func(project string) (total, rejected int) {
				t.Helper()
				require.NoError(t, r.runtime.QueryRow(r.ctx, `
					SELECT count(*), count(*) FILTER (WHERE role_id=$3 AND verification_status='REJECTED')
					FROM kaname.access_binding_target_members
					WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2`,
					id, project, domain.ClusterAdminRoleID).Scan(&total, &rejected))
				return total, rejected
			}
			_, queue := newReconciler(r.runtime)
			backfill := kanamepg.NewBackfillAdapter(r.runtime)
			var lastProject string
			for attempt := 1; attempt <= ordinaryAttempts; attempt++ {
				select {
				case resume := <-trace.beforeEntry:
					before, err := queue.BindingRootEpoch(r.ctx)
					require.NoError(t, err)
					_, lastProject = register(attempt)
					after, err := backfill.BindingRootEpoch(r.ctx)
					require.NoError(t, err)
					require.NotEqual(t, before, after, "registration commit must advance the root revision")
					current, err := queue.BindingRootEpoch(r.ctx)
					require.NoError(t, err)
					require.Equal(t, after, current, "both workers must see the same committed revision")
					total, _ := members(lastProject)
					require.Zero(t, total, "registration itself must not materialize the other binding")
					close(resume)
				case <-finished:
					t.Fatalf("binding pass finished before registration %d: %v", attempt, runErr)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			select {
			case <-finished:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			require.Len(t, trace.epochErrors, ordinaryAttempts)
			for _, conflict := range trace.epochErrors {
				require.Equal(t, "binding stage changed", conflict.Message)
			}
			t.Logf("registrations committed during staging: %d, PostgreSQL 40001 conflicts: %d", ordinaryAttempts, len(trace.epochErrors))
			require.NoError(t, runErr, "the same background pass must finish once registrations stop")

			total, rejected := members(lastProject)
			require.Positive(t, total, "a fresh snapshot must include the last concurrent project")
			require.Equal(t, total, rejected)
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "admin", "project:"+ownProject))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+string(user), "admin", "project:"+lastProject))
		})
	}
}
