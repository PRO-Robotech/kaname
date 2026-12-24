// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

// Exercise the personal project grant on a mixed inventory large enough to
// exhaust the read budget when each coordinate captures two unused sources.
// Seed the unrelated accounts before activation. Only the enrolled registration
// path creates the grant under test.
func TestBindingStagePersonalProjectConvergesOnPopulatedInventory(t *testing.T) {
	var foreignProject string
	w, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		for i := range 116 {
			suffix := fmt.Sprintf("pop%03d", i)
			_, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, suffix)
			foreignProject = kac127SeedProject(t, r.ctx, r.admin, account, suffix)
		}
	})
	base := context.WithoutCancel(w.r.ctx)
	r := bindingFunctionalRequestRig(t, w.r, base)
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	out, err := registrar.Execute(r.ctx, registration.Input{Email: "new-owner@example.invalid", Password: "correct-horse-battery-staple-9"})
	require.NoError(t, store.err)
	require.NoError(t, err)
	user := string(out.View.User.ID)
	var id domain.AccessBindingID
	var project string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id,resource_id FROM kaname.access_bindings
 WHERE subject_id=$1 AND role_id=$2 AND resource_type='project' AND status='ACTIVE'`, user, domain.ClusterAdminRoleID).Scan(&id, &project))
	trace := &capturedGroupTrace{}
	engine := bindingStageEngine(t, r, trace)
	// The selector sweep first materializes the current program. The periodic
	// convergence pass must recheck it, including the foreign candidates.
	for i, pass := range []struct {
		name string
		run  func(context.Context, domain.AccessBindingID) error
	}{
		{"sweep", engine.SweepBinding},
		{"converge", engine.ConvergeBinding},
	} {
		t.Run(pass.name, func(t *testing.T) {
			req := bindingFunctionalRequestRig(t, r, base)
			require.NoError(t, pass.run(req.ctx, id))
			require.True(t, ledgerHasTuple(t, req.ctx, req.runtime, id, "user:"+user, "admin", "project:"+project))
			require.False(t, ledgerHasTuple(t, req.ctx, req.runtime, id, "user:"+user, "admin", "project:"+foreignProject))
			trace.mu.Lock()
			defer trace.mu.Unlock()
			require.Equal(t, i+1, trace.captureCalls)
			require.Equal(t, i+1, trace.prepareCalls)
			kanamepg.CheckPersonalProjectCaptureForTest(t, trace.payload, id, foreignProject, trace.beforeRRReads)
		})
	}
}
