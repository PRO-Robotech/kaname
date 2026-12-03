// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package reconcile

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	"github.com/stretchr/testify/require"
)

type groupGenerationProbe struct {
	objectDecisionProbe
	groups  []string
	handled bool
}

func (p *groupGenerationProbe) RunPendingGroupGeneration(_ context.Context, id string) ([]ObjectDecisionSize, bool, error) {
	p.groups = append(p.groups, id)
	return p.sizes, p.handled, p.err
}

func TestBackgroundGroupGenerationSelectsExactlyOneParticipant(t *testing.T) {
	ctx := context.Background()
	probe := &groupGenerationProbe{objectDecisionProbe: objectDecisionProbe{sizes: []ObjectDecisionSize{{Objects: 1, Tuples: 2}}}}
	object, err := NewObjectDecisionReconciler(probe, nil, catalogfixture.Source())
	require.NoError(t, err)
	groupErr := errors.New("membership participant")
	group := &objectTransactionProbe{err: groupErr}
	scoped := &Reconciler{tx: group}
	recorder := &sizeSpy{}
	outer := New(&objectTransactionProbe{}, nil, catalogfixture.Source()).WithSizeRecorder(recorder)
	require.NoError(t, outer.WithObjectReconciler(object))
	require.NoError(t, outer.WithGroupObjectReconciler(scoped))
	// Синхронный lifecycle вход всегда сохраняет прежний participant.
	require.ErrorIs(t, outer.ReconcileObject(ctx, "iam.group", "grpSync"), groupErr)
	require.Empty(t, probe.groups)

	require.NoError(t, outer.WithBackgroundGroupObjectReconciler(scoped))
	require.ErrorIs(t, outer.ReconcileObject(ctx, "iam.group", "grpClean"), groupErr)
	probe.handled = true
	require.NoError(t, outer.ReconcileObject(ctx, "iam.group", "grpDirty"))
	probe.err = errors.New("generation commit failed")
	require.ErrorIs(t, outer.ReconcileObject(ctx, "iam.group", "grpError"), probe.err)
	require.ErrorIs(t, outer.ReconcileObjectForward(ctx, "iam.group", "grpForward"), groupErr)
	require.ErrorIs(t, outer.ReconcileObjectForwardNoStale(ctx, "iam.group", "grpNew"), groupErr)
	require.Equal(t, []string{"grpClean", "grpDirty", "grpError"}, probe.groups)
	require.Equal(t, []string{"iam.group:grpSync", "iam.group:grpClean", "iam.group:grpForward", "iam.group:grpNew"}, group.calls)
	require.Empty(t, probe.routes)
	require.Equal(t, 1, recorder.calls)
}

type roleOrBindingGenerationProbe struct {
	calls   []string
	handled bool
	err     error
}

func (p *roleOrBindingGenerationProbe) RunPendingRoleOrBindingGeneration(_ context.Context, typ, id string) ([]ObjectDecisionSize, bool, error) {
	p.calls = append(p.calls, typ+":"+id)
	return []ObjectDecisionSize{{Objects: 1, Tuples: 1}}, p.handled, p.err
}

func TestBackgroundRoleGenerationPrecedesRoleAndGroupParticipants(t *testing.T) {
	ctx := context.Background()
	ordinaryErr := errors.New("ordinary object pass")
	ordinary := &objectTransactionProbe{err: ordinaryErr}
	groupErr := errors.New("ordinary Group pass")
	group := &objectTransactionProbe{err: groupErr}
	probe := &roleOrBindingGenerationProbe{handled: true}
	recorder := &sizeSpy{}
	engine := New(&objectTransactionProbe{}, nil, catalogfixture.Source()).WithSizeRecorder(recorder)
	require.NoError(t, engine.WithObjectReconciler(&Reconciler{tx: ordinary}))
	require.NoError(t, engine.WithBackgroundGroupObjectReconciler(&Reconciler{tx: group}))
	require.NoError(t, engine.WithBackgroundRoleOrBindingGenerationReconciler(probe))

	require.NoError(t, engine.ReconcileObject(ctx, "iam.role", "rolDirty"))
	require.NoError(t, engine.ReconcileObject(ctx, "iam.accessBinding", "acbDirty"))
	require.NoError(t, engine.ReconcileObject(ctx, "iam.group", "grpSecondary"))
	probe.err = errors.New("signed generation failed")
	require.ErrorIs(t, engine.ReconcileObject(ctx, "iam.group", "grpRetry"), probe.err)
	require.Empty(t, ordinary.calls)
	require.Empty(t, group.calls)
	probe.err, probe.handled = nil, false
	require.ErrorIs(t, engine.ReconcileObject(ctx, "iam.role", "rolClean"), ordinaryErr)
	require.ErrorIs(t, engine.ReconcileObject(ctx, "iam.accessBinding", "acbClean"), ordinaryErr)
	require.ErrorIs(t, engine.ReconcileObject(ctx, "iam.group", "grpClean"), groupErr)
	require.ErrorIs(t, engine.ReconcileObjectForward(ctx, "iam.group", "grpRegister"), groupErr)
	require.Equal(t, []string{
		"iam.role:rolDirty", "iam.accessBinding:acbDirty", "iam.group:grpSecondary",
		"iam.group:grpRetry", "iam.role:rolClean", "iam.accessBinding:acbClean", "iam.group:grpClean",
	}, probe.calls)
	require.Equal(t, []string{"iam.role:rolClean", "iam.accessBinding:acbClean"}, ordinary.calls)
	require.Equal(t, []string{"iam.group:grpClean", "iam.group:grpRegister"}, group.calls)
	require.Equal(t, 3, recorder.calls)
}
