// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type recordingEnrolledBindingMetadata struct {
	admissionError error
	checkedActor   domain.Subject
	checkedID      domain.AccessBindingID
	workerActor    domain.Subject
	patch          kaname.BindingMetadataDecision
}

func (r *recordingEnrolledBindingMetadata) CheckBindingMetadataScope(_ context.Context, actor domain.Subject, id domain.AccessBindingID) error {
	r.checkedActor, r.checkedID = actor, id
	return r.admissionError
}

func (r *recordingEnrolledBindingMetadata) UpdateBindingMetadata(_ context.Context, actor domain.Subject, patch kaname.BindingMetadataDecision) (domain.AccessBinding, bool, error) {
	r.workerActor, r.patch = actor, patch
	return domain.AccessBinding{}, false, iamerr.ErrPermissionDenied
}

func TestEnrolledBindingUpdateUnavailableWithoutRequiredWriter(t *testing.T) {
	u := NewUpdateAccessBindingUseCase(nil, nil).WithEnrolledBindingMetadata(nil)
	ctx := newOwnerContext("usr_acct_owner------")
	id := domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
	op, err := u.Execute(ctx, id, []string{"labels"}, false, domain.Labels{"team": "blue"})
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, op)
}

func TestEnrolledBindingUpdateAdmissionAndWorker(t *testing.T) {
	const owner, account, role = "usr_acct_owner------", "acc_gen1_metadata---", "rol_viewer_test_001-"
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: owner}
	for _, tc := range []struct {
		name                 string
		mask                 []string
		body                 domain.Labels
		admissionError       error
		applyDP, applyLabels bool
		labels               domain.Labels
	}{
		{name: "synchronous scope refusal", mask: []string{"labels"}, admissionError: iamerr.ErrPermissionDenied},
		{name: "explicit labels clear", mask: []string{"labels"}, applyLabels: true, labels: domain.Labels{}},
		{name: "explicit protection ignores labels", mask: []string{"deletion_protection"}, body: domain.Labels{"x": "y"}, applyDP: true},
		{name: "empty mask with absent labels", applyDP: true},
		{name: "empty mask with supplied labels", body: domain.Labels{"x": "y"}, applyDP: true, applyLabels: true, labels: domain.Labels{"x": "y"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newABFakeRepo(owner, account, "", role, "kaname.view", nil)
			id := seedAccountBinding(repo, account, role, false)
			repo.ab.Labels = domain.Labels{"kept": "yes"}
			ops := newFakeOpsRepo()
			recorder := &recordingEnrolledBindingMetadata{admissionError: tc.admissionError}
			uc := NewUpdateAccessBindingUseCase(repo, ops).WithEnrolledBindingMetadata(recorder)
			op, err := uc.Execute(newOwnerContext(owner), id, tc.mask, true, tc.body)
			require.Equal(t, actor, recorder.checkedActor)
			require.Equal(t, id, recorder.checkedID)
			if tc.admissionError != nil {
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				require.Nil(t, op)
				require.Empty(t, ops.ops)
				require.Empty(t, recorder.patch.ID)
				return
			}
			require.NoError(t, err)
			wait, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			require.NoError(t, operations.Wait(wait))
			completed, err := ops.Get(wait, op.ID)
			require.NoError(t, err)
			require.True(t, completed.Done)
			require.NotNil(t, completed.Error)
			require.Equal(t, actor, recorder.workerActor)
			require.Equal(t, kaname.BindingMetadataDecision{ID: id, DeletionProtection: true, ApplyDeletionProtection: tc.applyDP, ApplyLabels: tc.applyLabels, Labels: tc.labels}, recorder.patch)
			require.False(t, repo.ab.DeletionProtection)
			require.Equal(t, domain.Labels{"kept": "yes"}, repo.ab.Labels)
			require.Empty(t, repo.drainReconcileObjects())
		})
	}
}
