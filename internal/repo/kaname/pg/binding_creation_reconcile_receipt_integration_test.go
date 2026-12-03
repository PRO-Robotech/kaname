// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type bindingCreateReceipt struct {
	bindingID domain.AccessBindingID
	eventID   int64
}

type bindingCreateReceiptRead struct {
	bindingCreateReceipt
	sent bool
	err  error
}

// Observe the exact receipt read from the same primary as the ordinary writer.
type bindingCreateReceiptRepo struct {
	*kanamepg.Repository
	result chan bindingCreateReceiptRead
}

func (r *bindingCreateReceiptRepo) BindingCreationReconcileSent(ctx context.Context, bindingID domain.AccessBindingID, eventID int64) (bool, error) {
	sent, err := r.Repository.BindingCreationReconcileSent(ctx, bindingID, eventID)
	r.result <- bindingCreateReceiptRead{bindingCreateReceipt: bindingCreateReceipt{bindingID: bindingID, eventID: eventID}, sent: sent, err: err}
	return sent, err
}

// Pause only after the actual decision commit so the worker runs before the detached pass.
type bindingCreateReceiptDecision struct {
	*kanamepg.GrantPolicyWriters
	committed chan domain.AccessBindingID
	resume    chan struct{}
}

func (r *bindingCreateReceiptDecision) RunBindingDecision(ctx context.Context, actor domain.Subject, binding domain.AccessBinding, create bool,
	tuples func(domain.AccessBinding, domain.Role) []ab.RelationTuple,
	apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	if err := r.GrantPolicyWriters.RunBindingDecision(ctx, actor, binding, create, tuples, apply); err != nil {
		return err
	}
	r.committed <- binding.ID
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.resume:
		return nil
	}
}

func TestBindingCreationReceiptMatchesExactCompletedWorkerEvent(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r := writerProtocolRig(t)
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	ctx := r.ctx
	owner := bindingPublicOwner(t, r)
	recipient := seedMemberUser(t, ctx, r.admin, r.a, "binding-receipt-recipient")
	viewer := seedMemberUser(t, ctx, r.admin, r.a, "binding-receipt-viewer")
	allowBindingCreateTestActors(t, r, recipient, viewer)
	carrier := groupLifecycleBinding(t, r, r.a, viewer, "binding_receipt_viewer",
		domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"}})
	template := bindingRow(t, r, stageBinding(t, r, r.a, false))
	r.repo, _ = fullContractActivate(t, r)
	writers, err := kanamepg.NewGrantPolicyWriters(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	participant, err := kanamepg.NewResourceObjectParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	objects, err := participant.NewObjectReconciler(nil)
	require.NoError(t, err)
	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.WithObjectReconciler(objects))

	repo := &bindingCreateReceiptRepo{Repository: r.repo, result: make(chan bindingCreateReceiptRead, 1)}
	decision := &bindingCreateReceiptDecision{
		GrantPolicyWriters: writers, committed: make(chan domain.AccessBindingID, 1), resume: make(chan struct{}),
	}
	releaseDecision := sync.OnceFunc(func() { close(decision.resume) })
	t.Cleanup(releaseDecision)
	ops := operations.NewRepo(r.runtime, "kaname")
	create := bindingapp.NewCreateAccessBindingUseCase(repo, ops, rolePolicyCatalog(t, r)).WithBindingDecisions(decision).WithReconciler(engine)
	op, err := create.Execute(declarerCtx(ctx, owner), domain.AccessBinding{
		RoleID: template.RoleID, ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
		Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
		Target:   domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	var bindingID domain.AccessBindingID
	select {
	case bindingID = <-decision.committed:
	case <-ctx.Done():
		t.Fatal("ordinary joined Create did not commit")
	}
	require.NotEmpty(t, bindingID)
	queue := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	pending, err := queue.ClaimReconcileEvents(ctx, 64)
	require.NoError(t, err)
	var matching []reconcile_outbox.Event
	for _, event := range pending {
		if event.ObjectType == "iam.accessBinding" && event.ObjectID == string(bindingID) && event.EventType == reconcile_outbox.EventUpsert {
			matching = append(matching, event)
		}
	}
	require.Len(t, matching, 1)
	receipt := bindingCreateReceipt{bindingID: bindingID, eventID: matching[0].ID}
	checkSent := func(id domain.AccessBindingID, eventID int64, want bool) {
		t.Helper()
		sent, err := r.repo.BindingCreationReconcileSent(ctx, id, eventID)
		require.NoError(t, err)
		require.Equal(t, want, sent)
	}
	checkSent(receipt.bindingID, receipt.eventID, false)
	subject, object := "user:"+viewer, "iam_access_binding:"+string(receipt.bindingID)
	require.False(t, ledgerHasTuple(t, ctx, r.runtime, carrier, subject, "v_get", object))
	worker := seed.NewReconcileWorker(engine, queue, seed.ReconcileWorkerConfig{
		InitialSweepViaConvergence: true, DrainInterval: 25 * time.Millisecond, SweepInterval: time.Hour,
	})
	workerCtx, stopWorker := context.WithCancel(ctx)
	workerDone := make(chan error, 1)
	go func() { workerDone <- worker.Run(workerCtx) }()
	t.Cleanup(func() {
		stopWorker()
		assertWorkerStopped(t, workerDone)
	})
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		sent, err := r.repo.BindingCreationReconcileSent(ctx, receipt.bindingID, receipt.eventID)
		require.NoError(c, err)
		require.True(c, sent)
	}, 5*time.Second, 25*time.Millisecond)
	require.True(t, ledgerHasTuple(t, ctx, r.runtime, carrier, subject, "v_get", object))
	checkSent(template.ID, receipt.eventID, false)
	checkSent(receipt.bindingID, -receipt.eventID, false)
	releaseDecision()
	done := awaitOperation(t, ctx, ops, op.ID)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	var response iamv1.AccessBinding
	require.NoError(t, done.Response.UnmarshalTo(&response))
	require.Equal(t, string(bindingID), response.GetId())
	select {
	case read := <-repo.result:
		require.Equal(t, receipt, read.bindingCreateReceipt)
		require.NoError(t, read.err)
		require.True(t, read.sent)
	case <-ctx.Done():
		t.Fatal("detached reader did not observe the durable acknowledgment")
	}

	removed, _, err := reconcile_outbox.SweepDrained(ctx, r.runtime, 0, 64)
	require.NoError(t, err)
	require.Positive(t, removed)
	checkSent(receipt.bindingID, receipt.eventID, false)
}

func assertWorkerStopped(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Error("reconcile worker did not stop")
	}
}
