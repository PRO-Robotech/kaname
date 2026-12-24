// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package group

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

type lifecycleFactoryProbe struct {
	actor  domain.Subject
	writer Writer
	err    error
	kinds  []kaname.GroupMutation
	groups []domain.Group
}

func (p *lifecycleFactoryProbe) GroupLifecycleWriter(ctx context.Context, k kaname.GroupMutation, g domain.Group) (kaname.Writer, error) {
	p.actor = grantpolicy.Actor(ctx)
	p.kinds = append(p.kinds, k)
	p.groups = append(p.groups, g)
	return p.writer, p.err
}

type lifecycleWriterProbe struct {
	fakeGrpWriter
	commits     int
	rollbackErr error
	bodyErr     error
}

func (w *lifecycleWriterProbe) Commit(context.Context) error { w.commits++; return nil }
func (w *lifecycleWriterProbe) Rollback(ctx context.Context) error {
	w.rollbackErr = ctx.Err()
	return nil
}
func TestGroupLifecycleWorkersUseSelectedWriter(t *testing.T) {
	for _, kind := range []kaname.GroupMutation{kaname.GroupCreate, kaname.GroupUpdate, kaname.GroupDelete} {
		t.Run(string(kind), func(t *testing.T) {
			legacy, old := newFakeMemberRepo()
			selected := &lifecycleWriterProbe{}
			f := &lifecycleFactoryProbe{writer: selected}
			g := domain.Group{ID: testGroupID, AccountID: metaAcc, Name: "participant-group"}
			var err error
			switch kind {
			case kaname.GroupCreate:
				_, err = NewCreateGroupUseCase(legacy, nil).WithLifecycleWriter(f).doCreate(context.Background(), g, "actor")
			case kaname.GroupUpdate:
				_, err = NewUpdateGroupUseCase(legacy, nil).WithLifecycleWriter(f).doUpdate(context.Background(), g, []string{"name"}, "actor", []string{"name"}, nil)
			case kaname.GroupDelete:
				_, err = NewDeleteGroupUseCase(legacy, nil).WithLifecycleWriter(f).doDelete(context.Background(), g.ID, "actor", string(g.AccountID), nil)
			}
			require.NoError(t, err)
			require.Equal(t, 1, selected.commits)
			require.Empty(t, old.seq)
			require.False(t, old.committed)
			require.Equal(t, []kaname.GroupMutation{kind}, f.kinds)
			require.Equal(t, g.ID, f.groups[0].ID)
			require.Equal(t, g.AccountID, f.groups[0].AccountID)
		})
	}
}
func TestGroupLifecycleEntryFailureAndCancelledRollback(t *testing.T) {
	var typedNil *lifecycleFactoryProbe
	for name, f := range map[string]kaname.GroupLifecycleWriterFactory{"nil": nil, "typed_nil": typedNil, "closed": &lifecycleFactoryProbe{err: errors.New("closed")}, "no_writer": &lifecycleFactoryProbe{}, "ownership_changed": &lifecycleFactoryProbe{err: kaname.ErrAuthorityClassificationChanged}} {
		t.Run(name, func(t *testing.T) {
			legacy, old := newFakeMemberRepo()
			for _, kind := range []kaname.GroupMutation{kaname.GroupCreate, kaname.GroupUpdate, kaname.GroupDelete} {
				err := (lifecycleWriterSelection{true, f}).run(context.Background(), legacy, kind, domain.Group{ID: testGroupID}, func(context.Context, Writer) error { t.Fatal("body reached after failed entry"); return nil })
				require.Error(t, err)
			}
			require.Empty(t, old.seq)
			require.False(t, old.committed)
		})
	}
	repo, _ := newFakeMemberRepo()
	selected := &lifecycleWriterProbe{}
	f := &lifecycleFactoryProbe{writer: selected}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, err := withGroupLifecycleTx(ctx, lifecycleWriterSelection{true, f}, repo, kaname.GroupCreate, domain.Group{ID: testGroupID}, func(context.Context, Writer) (string, error) { cancel(); return "partial", nil })
	require.Error(t, err)
	require.Empty(t, out)
	require.Zero(t, selected.commits)
	require.NoError(t, selected.rollbackErr)
}

// Этот double проверяет выбор порта; retry/abort проверяются отдельными PG controls.
func (p *lifecycleFactoryProbe) ExecutePreparedWrite(ctx context.Context, open func(context.Context) (kaname.Writer, error), action func(context.Context, kaname.Writer) error) error {
	w, err := open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	if err = action(ctx, w); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return w.Commit(ctx)
}

func TestCreateGroupCarriesTypedIssuerIntoWorker(t *testing.T) {
	for name, ctx := range nonOwnerCtxs() {
		t.Run(name, func(t *testing.T) {
			ops := newFakeGrpOps()
			factory := &lifecycleFactoryProbe{writer: &lifecycleWriterProbe{}}
			uc := NewCreateGroupUseCase(newFakeGrpRepo(), ops).WithLifecycleWriter(factory)
			op, err := uc.Execute(ctx, domain.Group{AccountID: metaAcc, Name: "group-with-issuer"})
			require.NoError(t, err)
			var done *operations.Operation
			require.Eventually(t, func() bool {
				done, _ = ops.Get(ctx, op.ID)
				return done != nil && done.Done
			}, 2*time.Second, time.Millisecond)
			require.Nil(t, done.Error)
			require.Equal(t, grantpolicy.Actor(ctx), factory.actor)
		})
	}
}

type groupCreateCapture struct {
	snapshot *authzsnapshot.Snapshot
	group    domain.Group
	actor    domain.Subject
}

func (p *groupCreateCapture) CreateGroup(ctx context.Context, g domain.Group, actor domain.Subject) (domain.Group, error) {
	p.snapshot, _ = authzsnapshot.FromContext(ctx)
	p.group, p.actor = g, actor
	return g, nil
}

func TestFullGroupCreateWorkerRetainsCallerAndPublication(t *testing.T) {
	for name, actorCtx := range nonOwnerCtxs() {
		t.Run(name, func(t *testing.T) {
			snap := &authzsnapshot.Snapshot{Revision: 8, Digest: "group-revision-8", ConfirmedAt: time.Now(), Plans: &authzmodel.Plans{}, Facts: &catalog.Facts{}}
			ctx, err := authzsnapshot.WithContext(actorCtx, snap)
			require.NoError(t, err)
			ops := newFakeGrpOps()
			captured := new(groupCreateCapture)
			legacy, old := newFakeMemberRepo()
			uc := NewCreateGroupUseCase(legacy, ops).WithGroupCreationWriter(captured)
			op, err := uc.Execute(ctx, domain.Group{AccountID: metaAcc})
			require.NoError(t, err)
			var done *operations.Operation
			require.Eventually(t, func() bool { done, _ = ops.Get(ctx, op.ID); return done != nil && done.Done }, 2*time.Second, time.Millisecond)
			require.Nil(t, done.Error)
			m := new(iamv1.CreateGroupMetadata)
			require.NoError(t, done.Metadata.UnmarshalTo(m))
			require.Equal(t, m.GetGroupId(), string(captured.group.ID))
			require.NotEmpty(t, captured.group.Name)
			require.Equal(t, grantpolicy.Actor(actorCtx), captured.actor)
			require.Same(t, snap, captured.snapshot)
			require.Empty(t, old.seq)
			require.False(t, old.committed)
		})
	}
}
