// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// update_labels_test.go — unit-тесты UpdateAccessBindingUseCase для own-resource
// labels (T3.3 unify IAM label-scope, chunk 2 / T3.3-IMM-01).
//
// AB mutable-набор расширен до {deletion_protection, labels}. Любой ИНОЙ путь
// mask (role_id / subject / scope / resource_*) → sync INVALID_ARGUMENT (immutable
// набор НЕ ослаблен — добавлен только labels). Изменение labels co-commit'ит
// reconcile-event "iam.accessBinding" в writer-tx (D-6 catalog-видимость).
//
// Реальный round-trip + iam-direct материализация — в integration
// (pg/access_binding_labels_integration_test.go).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// T3.3-IMM-01 happy: Update(update_mask=["labels"]) sets labels and co-commits a
// reconcile event on iam.accessBinding.
func TestAccessBinding_Update_T33IMM01_LabelsMutable(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_t33_lbl---------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, false)

	uc := NewUpdateAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), id,
		[]string{"labels"}, false, domain.Labels{"stage": "prod"})
	require.NoError(t, err)
	require.NotNil(t, op)
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(waitCtx))

	repo.mu.Lock()
	gotLabels := repo.ab.Labels
	repo.mu.Unlock()
	assert.Equal(t, domain.Labels{"stage": "prod"}, gotLabels, "labels applied via UpdateLabels")
	assert.Contains(t, repo.drainReconcileObjects(), string(id),
		"labels change co-commits a reconcile-event on iam.accessBinding")
}

// T3.3-IMM-01 negative: role_id in update_mask → sync INVALID_ARGUMENT (immutable
// set NOT weakened — only labels was added).
func TestAccessBinding_Update_T33IMM01_RoleIDImmutable(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_t33_imm---------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, true)

	uc := NewUpdateAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), id,
		[]string{"role_id"}, false, nil)
	require.Error(t, err)
	assert.Nil(t, op)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code(),
		"role_id in update_mask → INVALID_ARGUMENT (immutable)")
}

// deletion_protection remains mutable alongside labels (set not weakened).
func TestAccessBinding_Update_T33IMM01_DeletionProtectionStillMutable(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_t33_dp----------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, true)

	uc := NewUpdateAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), id,
		[]string{"deletion_protection"}, false, nil)
	require.NoError(t, err)
	require.NotNil(t, op)
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(waitCtx))

	repo.mu.Lock()
	got := repo.ab.DeletionProtection
	repo.mu.Unlock()
	assert.False(t, got, "deletion_protection cleared (still mutable alongside labels)")
}

type bindingUpdateOperations struct {
	*fakeOpsRepo
	beforeCreate func()
}

func (r *bindingUpdateOperations) Create(ctx context.Context, op operations.Operation) error {
	r.beforeCreate()
	return r.fakeOpsRepo.Create(ctx, op)
}

func TestAccessBindingUpdateUsesLabelsFromWriter(t *testing.T) {
	const owner, account, role = "usr_acct_owner------", "acc_t33_lbl---------", "rol_viewer_test_001-"
	for _, tc := range []struct {
		name          string
		initial       domain.Labels
		concurrent    domain.Labels
		wantReconcile bool
	}{
		{name: "changed after matching preflight", concurrent: domain.Labels{"stage": "prod"}, wantReconcile: true},
		{name: "already cleared after preflight", initial: domain.Labels{"stage": "prod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newABFakeRepo(owner, account, "", role, "kaname.view", nil)
			id := seedAccountBinding(repo, account, role, false)
			repo.ab.Labels = tc.initial
			ops := &bindingUpdateOperations{fakeOpsRepo: newFakeOpsRepo(), beforeCreate: func() {
				repo.mu.Lock()
				defer repo.mu.Unlock()
				repo.ab.Labels = tc.concurrent
			}}
			uc := NewUpdateAccessBindingUseCase(repo, ops).WithRelationStore(newRecordingFGA(), nil)
			op, err := uc.Execute(newOwnerContext(owner), id, []string{"labels"}, false, nil)
			require.NoError(t, err)
			wait, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			require.NoError(t, operations.Wait(wait))
			done, err := ops.Get(wait, op.ID)
			require.NoError(t, err)
			require.True(t, done.Done)
			require.Nil(t, done.Error)

			repo.mu.Lock()
			labels := repo.ab.Labels
			repo.mu.Unlock()
			require.Empty(t, labels)
			if tc.wantReconcile {
				require.Equal(t, []string{string(id)}, repo.drainReconcileObjects())
			} else {
				require.Empty(t, repo.drainReconcileObjects())
			}
		})
	}
}
