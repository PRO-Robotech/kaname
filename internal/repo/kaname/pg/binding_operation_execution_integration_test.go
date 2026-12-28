// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func bindingOperationRepo(t *testing.T, r protocolRig) *kanamepg.OperationRepo {
	t.Helper()
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	return ops
}

func requireBindingOperationApplied(t *testing.T, r protocolRig, op *operations.Operation, id string) *iamv1.AccessBinding {
	t.Helper()
	require.Nil(t, op.Error)
	require.NotNil(t, op.Response)
	var binding iamv1.AccessBinding
	require.NoError(t, op.Response.UnmarshalTo(&binding))
	require.Equal(t, id, binding.GetId())
	var applied bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT coalesce(execution_effect='applied',false)
		AND execution_token IS NOT NULL FROM ONLY kaname.operations WHERE id=$1`, op.ID).Scan(&applied))
	require.True(t, applied)
	return &binding
}

func TestBindingOperationLegacyWritersRecordCreationAndNoop(t *testing.T) {
	r, _ := writerProtocolRigBeforePreparation(t)
	owner := bindingPublicOwner(t, r)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-execution-recipient")
	template := bindingRow(t, r, stageBinding(t, r, r.a, false))
	ops := bindingOperationRepo(t, r)
	ctx := declarerCtx(r.ctx, owner)
	create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r))
	op, err := create.Execute(ctx, domain.AccessBinding{
		RoleID: template.RoleID, ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
		Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
		Target:   domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	var meta iamv1.CreateAccessBindingMetadata
	require.NoError(t, op.Metadata.UnmarshalTo(&meta))
	requireBindingOperationApplied(t, r, awaitOperation(t, r.ctx, ops, op.ID), meta.AccessBindingId)
	target := domain.AccessBindingID(meta.AccessBindingId)
	before := bindingRow(t, r, target)
	update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops)
	op, err = update.Execute(ctx, target, []string{"deletion_protection"}, before.DeletionProtection, nil)
	require.NoError(t, err)
	updated := requireBindingOperationApplied(t, r, awaitOperation(t, r.ctx, ops, op.ID), meta.AccessBindingId)
	require.Equal(t, before.DeletionProtection, updated.GetDeletionProtection())
	require.Equal(t, before, bindingRow(t, r, target))
}

type bindingUpdateCommitBarrier struct {
	*kanamepg.GrantPolicyWriters
	applied chan struct{}
	release chan struct{}
}

func (b bindingUpdateCommitBarrier) RunBindingMetadataDecision(ctx context.Context, actor domain.Subject,
	request kaname.BindingMetadataDecision, apply func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	return b.GrantPolicyWriters.RunBindingMetadataDecision(ctx, actor, request,
		func(ctx context.Context, w kaname.SemanticAuthorityWriter, current domain.AccessBinding, role domain.Role) error {
			if err := apply(ctx, w, current, role); err != nil {
				return err
			}
			close(b.applied)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-b.release:
				return nil
			}
		})
}

func TestBindingOperationCancellationRollsBackMetadataAndReconcile(t *testing.T) {
	r := writerProtocolRig(t)
	owner := bindingPublicOwner(t, r)
	target := stageBinding(t, r, r.a, false)
	seedBindingUpdateMethod(t, r, owner, target)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops := bindingOperationRepo(t, r)
	gate := bindingUpdateCommitBarrier{writers, make(chan struct{}), make(chan struct{})}
	defer func() {
		select {
		case <-gate.release:
		default:
			close(gate.release)
		}
	}()
	update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithBindingDecisions(gate)
	before := bindingRow(t, r, target)
	count := func() int {
		t.Helper()
		var events int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
			WHERE object_type='iam.accessBinding' AND object_id=$1`, string(target)).Scan(&events))
		return events
	}
	beforeEvents := count()
	ctx := declarerCtx(r.ctx, owner)
	op, err := update.Execute(ctx, target, []string{"labels"}, false, domain.Labels{"purpose": "canceled"})
	require.NoError(t, err)
	select {
	case <-gate.applied:
	case <-r.ctx.Done():
		t.Fatal("binding metadata worker did not apply the mutation inside its transaction")
	}
	require.NoError(t, ops.Cancel(r.ctx, op.ID))
	close(gate.release)
	done := awaitOperation(t, r.ctx, ops, op.ID)
	require.NotNil(t, done.Error)
	require.EqualValues(t, codes.Canceled, done.Error.Code)
	require.Nil(t, done.Response)
	require.Equal(t, before, bindingRow(t, r, target))
	require.Equal(t, beforeEvents, count())
	var effect *string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT execution_effect FROM ONLY kaname.operations WHERE id=$1`, op.ID).Scan(&effect))
	require.Nil(t, effect)
}

// Pause a metadata writer after its snapshot and before acquiring the binding
// lock. Authorization-only preparation uses an empty patch and never pauses.
type bindingNoopPrepareBarrier struct {
	armed   atomic.Bool
	started chan struct{}
	release chan struct{}
}

func (b *bindingNoopPrepareBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.HasPrefix(data.SQL, "SELECT kaname.authority_binding_gen1_metadata_prepare_v1(") || len(data.Args) < 5 {
		return ctx
	}
	patch, ok := data.Args[4].(json.RawMessage)
	if ok && len(patch) > 2 && b.armed.CompareAndSwap(true, false) {
		close(b.started)
		select {
		case <-ctx.Done():
		case <-b.release:
		}
	}
	return ctx
}

func (*bindingNoopPrepareBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func requireBindingNoopPreservesConcurrentProtection(t *testing.T, r protocolRig, h *bindingapp.Handler,
	ctx context.Context, ops operations.Repo, target domain.AccessBindingID, gate *bindingNoopPrepareBarrier) {
	t.Helper()
	gate.armed.Store(true)
	defer close(gate.release)
	noop, err := h.Update(ctx, &iamv1.UpdateAccessBindingRequest{
		AccessBindingId: string(target), UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"accessLabels"}},
		AccessLabels: map[string]string{"managed": "yes"},
	})
	require.NoError(t, err)
	select {
	case <-gate.started:
	case <-ctx.Done():
		t.Fatal("protected no-op did not reach the signed preparation with its snapshot")
	}
	change, err := h.Update(ctx, &iamv1.UpdateAccessBindingRequest{
		AccessBindingId: string(target), UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"deletion_protection"}},
		DeletionProtection: true,
	})
	require.NoError(t, err)
	require.True(t, requireBindingOperationApplied(t, r, awaitDelegatedOperation(t, ctx, ops, change.Id), string(target)).GetDeletionProtection())
	gate.release <- struct{}{}
	done := awaitOperation(t, ctx, ops, noop.Id)
	require.True(t, requireBindingOperationApplied(t, r, done, string(target)).GetDeletionProtection())
	require.True(t, bindingRow(t, r, target).DeletionProtection)
}
