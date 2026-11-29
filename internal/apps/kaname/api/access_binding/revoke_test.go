// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

// revoke_test.go — unit-тесты soft-revoke (redesign-2026 F10 IAM-1-28). Через
// in-memory abFakeRepo (без БД); atomic CAS-backstop + concurrent-race — в
// integration (pg/access_binding_revoke_integration_test.go).
//
// Покрытие sync-path (thin transport → use-case):
//   - malformed id → sync INVALID_ARGUMENT первым стейтментом (до repo).
//   - protected binding → sync FAILED_PRECONDITION ("...before revoke") до Operation.
//   - unauthorized caller на protected → PERMISSION_DENIED (grant-authority ДО
//     deletion_protection pre-check — не течёт protection-state, anti-leak).
//   - unprotected → Operation; после done fake-binding RETAINED со status=REVOKED
//     (контраст с Delete=hard, где row исчезает).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	repogd "github.com/PRO-Robotech/kaname/internal/repo/kaname/grant_delegation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-1-28 sync-gate: malformed AB id → INVALID_ARGUMENT first statement (before repo).
func TestAccessBinding_Revoke_MalformedID_SyncInvalidArgument(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_rev_bad---------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)

	uc := NewRevokeAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), domain.AccessBindingID("not-an-acb-id"))
	require.Error(t, err)
	assert.Nil(t, op, "no Operation on a sync INVALID_ARGUMENT")
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

// IAM-1-28 edge (delete-parity): Revoke on a protected binding → sync FAILED_PRECONDITION.
func TestAccessBinding_Revoke_Protected_SyncFailedPrecondition(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_rev_prot--------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, true) // protected

	uc := NewRevokeAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), id)
	require.Error(t, err)
	assert.Nil(t, op, "no Operation on a sync FAILED_PRECONDITION")
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "deletion_protection enabled")
	assert.Contains(t, st.Message(), "before revoke")
}

// IAM-1-28 anti-leak: unauthorized caller on a protected binding → PERMISSION_DENIED
// (grant-authority runs BEFORE the deletion_protection pre-check; protection-state
// must not leak to a non-owner). Exact mirror of the Delete anti-leak invariant.
func TestAccessBinding_Revoke_Protected_Unauthorized_NoLeak(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_rev_leak--------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, true) // protected

	rs := &scopedFGA{allow: map[string]bool{}} // no admin → no grant-authority
	uc := NewRevokeAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(rs, nil)

	op, err := uc.Execute(clusterAdminCtx("usr_intruder"), id)
	require.Error(t, err)
	assert.Nil(t, op, "no Operation for an unauthorized caller")
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.PermissionDenied, st.Code(),
		"unauthorized caller on a protected binding → PERMISSION_DENIED (not FAILED_PRECONDITION)")
	assert.NotContains(t, st.Message(), "deletion_protection",
		"must NOT leak deletion_protection state to an unauthorized caller")
}

// IAM-1-28 positive: Revoke on an unprotected binding → Operation; after done the
// row is RETAINED with status=REVOKED (soft), contrast with Delete=hard.
func TestAccessBinding_Revoke_Unprotected_SoftRevoke_OpDone(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_rev_ok----------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, false) // unprotected

	uc := NewRevokeAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), id)
	require.NoError(t, err)
	require.NotNil(t, op)

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(waitCtx))

	// Soft: the fake binding is RETAINED and transitioned to REVOKED (not deleted).
	repo.mu.Lock()
	defer repo.mu.Unlock()
	require.NotNil(t, repo.ab, "soft-revoke retains the row (contrast with Delete=hard)")
	assert.Equal(t, id, repo.ab.ID)
	assert.Equal(t, domain.AccessBindingStatusRevoked, repo.ab.Status)
	require.NotNil(t, repo.ab.RevokedAt, "revoked_at stamped")
	require.NotNil(t, repo.ab.RevokedByUserID, "revoked_by retained (audit)")
}

func TestAccessBinding_PureWithdrawalRequiresCurrentAuthority(t *testing.T) {
	world := newConnWorld()
	const author = "usr00000000000000011"
	authorCtx := operations.WithPrincipal(context.Background(), operations.Principal{Type: "user", ID: author})
	delegateCtx := asDelegate(world)

	methods := []struct {
		name        string
		call        func(*Handler, context.Context, string) (*operationpb.Operation, error)
		finalStatus domain.AccessBindingStatus
	}{
		{name: "Revoke", finalStatus: domain.AccessBindingStatusRevoked, call: func(h *Handler, ctx context.Context, id string) (*operationpb.Operation, error) {
			return h.Revoke(ctx, &iamv1.RevokeAccessBindingRequest{AccessBindingId: id})
		}},
		{name: "Delete", call: func(h *Handler, ctx context.Context, id string) (*operationpb.Operation, error) {
			return h.Delete(ctx, &iamv1.DeleteAccessBindingRequest{AccessBindingId: id})
		}},
	}
	cases := []struct {
		name             string
		caller           context.Context
		delegationStatus domain.GrantDelegationStatus
		nativeRights     bool
		wantAllowed      bool
	}{
		{name: "delegate with active delegation", caller: delegateCtx, delegationStatus: domain.GrantDelegationActive, wantAllowed: true},
		{name: "delegate with revoked delegation", caller: delegateCtx, delegationStatus: domain.GrantDelegationRevoked},
		{name: "author without current authority", caller: authorCtx},
		{name: "author with current authority", caller: authorCtx, nativeRights: true, wantAllowed: true},
	}

	for _, method := range methods {
		for _, tc := range cases {
			t.Run(method.name+"/"+tc.name, func(t *testing.T) {
				backing := newABFakeRepo(string(world.owner), string(world.acc), "", string(world.role), "registry.puller", nil)
				id := seedAccountBinding(backing, string(world.acc), string(world.role), false)
				backing.ab.SubjectType = domain.SubjectTypeServiceAccount
				backing.ab.SubjectID = domain.SubjectID(world.subjectSA)
				backing.ab.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "registry.registries", ID: "reg-withdrawal"}}}
				repo := &withdrawalTestRepo{abFakeRepo: backing}
				if tc.delegationStatus != "" {
					backing.ab.DelegationID = world.d.ID
					repo.delegation = world.d
					// The binding read can precede the cascade commit while the
					// separate lookup of its delegation already sees REVOKED.
					repo.delegation.Status = tc.delegationStatus
				} else {
					backing.ab.GrantedByUserID = author
				}

				relations := &scopedFGA{}
				if tc.nativeRights {
					relations.allow = map[string]bool{
						RemovalRelation + "|" + RemovalObjectType + ":" + string(id): true,
						"admin|account:" + string(world.acc):                         true,
					}
				}
				ops := newFakeOpsRepo()
				delegated := NewDelegatedGrantPath(repo, relations)
				del := NewDeleteAccessBindingUseCase(repo, ops).WithRelationStore(relations, nil).WithDelegatedGrantPath(delegated)
				rev := NewRevokeAccessBindingUseCase(repo, ops).WithRelationStore(relations, nil).WithDelegatedGrantPath(delegated)
				handler := NewHandler(nil, del, nil, nil, nil, nil, nil).WithRevoke(rev)
				op, err := method.call(handler, tc.caller, string(id))
				if !tc.wantAllowed {
					require.Error(t, err)
					require.Equal(t, codes.PermissionDenied, status.Code(err))
					require.Equal(t, "permission denied", status.Convert(err).Message())
					require.Nil(t, op)
					ops.mu.Lock()
					defer ops.mu.Unlock()
					require.Empty(t, ops.ops, "denied request must not persist an operation")
					require.Empty(t, backing.txOpTrace(), "denied request must not begin a withdrawal")
					return
				}

				require.NoError(t, err)
				require.NotEmpty(t, op.GetId())
				waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				require.NoError(t, operations.Wait(waitCtx))
				storedOp, err := ops.Get(tc.caller, op.GetId())
				require.NoError(t, err)
				require.True(t, storedOp.Done)
				require.Nil(t, storedOp.Error)
				storedBinding, err := (&fakeABRdr{repo: backing}).Get(tc.caller, id)
				if method.finalStatus == "" {
					require.ErrorIs(t, err, iamerr.ErrNotFound)
					return
				}
				require.NoError(t, err)
				require.Equal(t, method.finalStatus, storedBinding.Status)
			})
		}
	}
}

type withdrawalTestRepo struct {
	*abFakeRepo
	delegation domain.GrantDelegation
}

func (r *withdrawalTestRepo) Reader(context.Context) (Reader, error) {
	return &withdrawalTestReader{abFakeReader: &abFakeReader{repo: r.abFakeRepo}, bindings: r.bindings()}, nil
}

func (r *withdrawalTestRepo) Writer(context.Context) (Writer, error) {
	return &withdrawalTestWriter{
		abFakeWriter: &abFakeWriter{abFakeReader: abFakeReader{repo: r.abFakeRepo}},
		bindings:     r.bindings(),
	}, nil
}

func (r *withdrawalTestRepo) bindings() *withdrawalTestBindings {
	return &withdrawalTestBindings{
		fakeABRdr:  &fakeABRdr{repo: r.abFakeRepo},
		fakeABWtr:  &fakeABWtr{repo: r.abFakeRepo},
		delegation: withdrawalTestDelegation{row: r.delegation},
	}
}

type withdrawalTestReader struct {
	*abFakeReader
	bindings *withdrawalTestBindings
}

func (r *withdrawalTestReader) AccessBindings() repoab.ReaderIface {
	return r.bindings
}

type withdrawalTestWriter struct {
	*abFakeWriter
	bindings *withdrawalTestBindings
}

func (w *withdrawalTestWriter) AccessBindingsW() repoab.WriterIface {
	return w.bindings
}

type withdrawalTestBindings struct {
	*fakeABRdr
	*fakeABWtr
	delegation withdrawalTestDelegation
}

func (r *withdrawalTestBindings) GrantDelegations() repogd.ReaderIface {
	return r.delegation
}

func (w *withdrawalTestBindings) GrantDelegationsW() repogd.WriterIface {
	return w.delegation
}

type withdrawalTestDelegation struct {
	repogd.ReaderIface
	repogd.WriterIface
	row domain.GrantDelegation
}

func (d withdrawalTestDelegation) Get(_ context.Context, id domain.GrantDelegationID) (domain.GrantDelegation, error) {
	if id == "" || id != d.row.ID {
		return domain.GrantDelegation{}, iamerr.ErrNotFound
	}
	return d.row, nil
}

func (d withdrawalTestDelegation) AccountOf(ctx context.Context, id domain.GrantDelegationID) (domain.AccountID, error) {
	row, err := d.Get(ctx, id)
	return row.AccountID, err
}

// IAM-1-28 critical-section (ban #10 — DB-level serialization, not a software
// check-then-act): the soft-revoke writer-tx MUST take the binding's EXCLUSIVE
// xact advisory lock — the same hashtext(binding_id) key the reconciler's
// AcquireBindingLock / AcquireBindingLockShared use — as its FIRST statement, and
// read the emitted-tuple ledger only INSIDE that critical section, after the
// ACTIVE→REVOKED CAS.
//
// Why the order is the contract (not cosmetics): a concurrent
// ReconcileBindingForward pass holds only a SHARE lock, so with no lock on the
// revoke side the two txs do not conflict at all. The forward pass then commits a
// NEW ledger row (+ writes its FGA tuple post-commit) in the window between the
// revoke's ledger snapshot and its commit — that tuple is absent from the revoke's
// delete-set, and since a REVOKED binding short-circuits `!bs.Active` in both
// reconcileBinding and both forward paths, NOTHING ever reclaims it: the revoked
// subject keeps that object's verbs forever. Taking the EXCLUSIVE lock first makes
// the two txs strictly serial in either direction (forward-then-revoke ⇒ the new
// row is in the snapshot; revoke-then-forward ⇒ the forward re-reads status and
// no-ops).
func TestAccessBinding_Revoke_TakesExclusiveBindingLockBeforeLedgerRead(t *testing.T) {
	const ownerID, accountID, roleID = "usr_acct_owner------", "acc_rev_lock--------", "rol_viewer_test_001-"
	repo := newABFakeRepo(ownerID, accountID, "", roleID, "kaname.view", nil)
	id := seedAccountBinding(repo, accountID, roleID, false)

	uc := NewRevokeAccessBindingUseCase(repo, newFakeOpsRepo()).WithRelationStore(newRecordingFGA(), nil)
	op, err := uc.Execute(newOwnerContext(ownerID), id)
	require.NoError(t, err)
	require.NotNil(t, op)

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(waitCtx))

	trace := repo.txOpTrace()
	require.NotEmpty(t, trace, "the revoke writer-tx must issue serialization statements")
	assert.Equal(t, "advisory_xact_lock:"+string(id), trace[0],
		"the EXCLUSIVE binding advisory lock must be the FIRST statement of the revoke writer-tx "+
			"(same hashtext(binding_id) key as the reconciler's AcquireBindingLock)")

	idxOf := func(op string) int {
		for i, got := range trace {
			if got == op {
				return i
			}
		}
		return -1
	}
	cas := idxOf("revoke_guarded:" + string(id))
	ledger := idxOf("select_emitted_tuples:" + string(id))
	require.GreaterOrEqual(t, cas, 0, "the status CAS must run")
	require.GreaterOrEqual(t, ledger, 0, "the emitted-tuple ledger must be read")
	assert.Greater(t, ledger, cas,
		"the ledger snapshot must be taken AFTER the ACTIVE→REVOKED CAS, so it can never miss "+
			"a row a racing forward pass added before the status flipped")
}
