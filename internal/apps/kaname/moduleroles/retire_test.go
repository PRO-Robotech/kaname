// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleroles

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/stretchr/testify/require"
)

type retirementWriter struct {
	RoleWriter
	live        []domain.Role
	readErr     error
	writeErr    error
	out         domain.RoleRetirement
	reads       int
	retirements []domain.RoleID
}

func (w *retirementWriter) LiveSystemRoles(context.Context) ([]domain.Role, error) {
	w.reads++
	return w.live, w.readErr
}

func (w *retirementWriter) RetireRole(_ context.Context, id domain.RoleID, _, _, _ string) (domain.RoleRetirement, error) {
	w.retirements = append(w.retirements, id)
	return w.out, w.writeErr
}

func TestRetireReportsWhetherItAssignedTheFailedRole(t *testing.T) {
	const module = "vpc"
	const role domain.RoleName = "vpc.network.admin"
	readErr := errors.New("inventory read failed")
	writeErr := errors.New("retirement failed")
	declared, err := manifest.Load([]byte("apiVersion: iam/v1\nmodule: vpc\nroles: []\n"))
	require.NoError(t, err)
	require.True(t, declared.RolesDeclared())

	t.Run("absent", func(t *testing.T) {
		var rep Report
		w := &retirementWriter{readErr: readErr}
		name, assigned, err := (&Applier{}).retire(t.Context(), w, &manifest.Manifest{Module: module}, BootActorID, &rep)
		require.NoError(t, err)
		require.Empty(t, name)
		require.False(t, assigned)
		require.Zero(t, w.reads)
		require.Equal(t, Report{}, rep)
	})

	for _, tc := range []struct {
		name       string
		readErr    error
		writeErr   error
		marked     bool
		wantName   domain.RoleName
		wantAssign bool
		wantError  string
	}{
		{name: "read failure", readErr: readErr, wantError: "живые системные роли: inventory read failed"},
		{name: "writer refusal", writeErr: writeErr, wantName: role, wantAssign: true, wantError: "vpc.network.admin: retirement failed"},
		{name: "missing mark", wantName: role, wantAssign: true, wantError: "vpc.network.admin: писатель не пометил строку и не отказал"},
		{name: "success", marked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &retirementWriter{
				live:    []domain.Role{{Name: role, ClusterID: domain.ClusterSingletonID}},
				readErr: tc.readErr, writeErr: tc.writeErr,
				out: domain.RoleRetirement{Marked: tc.marked, ResettledVerbs: 2, RemovedSelectors: 3},
			}
			var rep Report
			name, assigned, err := (&Applier{}).retire(t.Context(), w, declared, BootActorID, &rep)
			require.Equal(t, tc.wantName, name)
			require.Equal(t, tc.wantAssign, assigned)
			require.Equal(t, 1, w.reads)
			if tc.wantError != "" {
				require.EqualError(t, err, ErrWriteFailed.Error()+": "+tc.wantError)
				require.ErrorIs(t, err, ErrWriteFailed)
				require.True(t, rep.Census.Void())
			} else {
				require.NoError(t, err)
				require.Equal(t, ReconcileCensus{Module: module, LiveExamined: 1, OfThisModule: 1}, rep.Census)
				require.Equal(t, []string{string(role)}, rep.RetiredNames)
				require.Equal(t, 1, rep.Retired)
			}
			if tc.readErr != nil {
				require.ErrorIs(t, err, tc.readErr)
				require.Empty(t, w.retirements)
				return
			}
			require.Equal(t, []domain.RoleID{domain.SystemRoleID(role)}, w.retirements)
			if tc.writeErr != nil {
				require.ErrorIs(t, err, tc.writeErr)
				require.Zero(t, rep.Resettled)
				require.Zero(t, rep.Removed)
				return
			}
			require.Equal(t, 2, rep.Resettled)
			require.Equal(t, 3, rep.Removed)
		})
	}
}
