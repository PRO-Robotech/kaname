// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service_account

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationchange"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	sarepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/service_account"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	gstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestSetEnabledServiceAccount_PublicOperation(t *testing.T) {
	principal := operations.Principal{Type: "service_account", ID: negSaID}
	ctx := callerorigin.With(operations.WithPrincipal(t.Context(), principal), callerorigin.PresentedCredential)
	for _, tc := range []struct {
		name         string
		enabled      bool
		beginErr     error
		changeResult func(*domain.ServiceAccount)
		auditErr     error
		finishErr    error
		steps        []string
	}{
		{name: "enable", enabled: true, steps: []string{"begin", "set", "audit", "finish", "commit"}},
		{name: "disable", steps: []string{"begin", "set", "audit", "finish", "commit"}},
		{name: "owner no longer confirmed", beginErr: iamerr.ErrFailedPrecondition, steps: []string{"begin", "rollback"}},
		{name: "wrong result id", changeResult: func(sa *domain.ServiceAccount) { sa.ID = negSaID }, steps: []string{"begin", "set", "rollback"}},
		{name: "wrong result owner", changeResult: func(sa *domain.ServiceAccount) { sa.AccountID = negAcctID }, steps: []string{"begin", "set", "rollback"}},
		{name: "wrong result state", changeResult: func(sa *domain.ServiceAccount) { sa.Enabled = true }, steps: []string{"begin", "set", "rollback"}},
		{name: "audit refused", auditErr: iamerr.ErrUnavailable, steps: []string{"begin", "set", "audit", "rollback"}},
		{name: "completion refused", finishErr: iamerr.ErrFailedPrecondition, steps: []string{"begin", "set", "audit", "finish", "rollback"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newLcsRepo(nil)
			repo.sa.Enabled = !tc.enabled
			updated := repo.sa
			updated.Enabled = tc.enabled
			if tc.changeResult != nil {
				tc.changeResult(&updated)
			}
			probe := &stateChangeProbe{updated: updated, beginErr: tc.beginErr, auditErr: tc.auditErr, finishErr: tc.finishErr}
			ops := &stateChangeOperations{probe: probe}
			execute := NewDisableServiceAccountUseCase(repo, ops).WithServiceAccountStateWriter(probe).Execute
			var metadata proto.Message = &iamv1.DisableServiceAccountMetadata{ServiceAccountId: lcsSaID, AccountId: lcsAcctID}
			if tc.enabled {
				execute = NewEnableServiceAccountUseCase(repo, ops).WithServiceAccountStateWriter(probe).Execute
				metadata = &iamv1.EnableServiceAccountMetadata{ServiceAccountId: lcsSaID, AccountId: lcsAcctID}
			}
			op, err := execute(ctx, lcsSaID)
			require.NoError(t, err)
			waitCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			require.NoError(t, operations.Wait(waitCtx))

			require.Equal(t, op.ID, ops.admittedID)
			require.Equal(t, op.ID, ops.claimedID)
			require.False(t, ops.created)
			require.False(t, ops.markedDone)
			require.True(t, op.Metadata.MessageIs(metadata))
			gotMetadata, err := op.Metadata.UnmarshalNew()
			require.NoError(t, err)
			require.True(t, proto.Equal(metadata, gotMetadata))
			require.Equal(t, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: negSaID}, probe.writerActor)
			require.True(t, probe.resourceWorker)
			require.Equal(t, domain.ResourceRef{Type: "iam.serviceAccount", ID: lcsSaID}, probe.target)
			require.Equal(t, domain.AccountID(lcsAcctID), probe.owner)
			require.Equal(t, tc.steps, probe.steps)
			require.Equal(t, !tc.enabled, repo.sa.Enabled, "prepared writer selected")

			if tc.beginErr != nil || tc.changeResult != nil || tc.auditErr != nil || tc.finishErr != nil {
				require.NotNil(t, ops.failure)
				require.Nil(t, probe.committed)
				return
			}
			require.Nil(t, ops.failure)
			require.Equal(t, domain.ServiceAccountID(lcsSaID), probe.setID)
			require.Equal(t, tc.enabled, probe.setEnabled)
			require.NotNil(t, probe.committed)
			var reply iamv1.ServiceAccount
			require.NoError(t, probe.committed.UnmarshalTo(&reply))
			require.Equal(t, lcsSaID, reply.Id)
			require.Equal(t, lcsAcctID, reply.AccountId)
			require.Equal(t, tc.enabled, reply.Enabled)
			wantEvent := auditEventServiceAccountDisabled
			if tc.enabled {
				wantEvent = auditEventServiceAccountEnabled
			}
			require.Equal(t, service.AuditEvent{
				EventType:       wantEvent,
				TenantAccountID: lcsAcctID,
				Payload: map[string]any{
					"actor": principal.ID, "resource_type": "service_account",
					"actor_type": principal.Type, "operation_id": op.ID,
					"resource_id": lcsSaID, "account_id": lcsAcctID, "enabled": tc.enabled,
				},
			}, probe.audit)
		})
	}
}

func TestSetEnabledServiceAccount_LegacyOperation(t *testing.T) {
	repo := newLcsRepo(nil)
	ops := &stateChangeOperations{}
	op, err := NewEnableServiceAccountUseCase(repo, ops).Execute(negAuthedCtx(), lcsSaID)
	require.NoError(t, err)
	require.NotNil(t, op)
	waitCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(waitCtx))
	require.True(t, ops.created)
	require.True(t, ops.markedDone)
	require.Empty(t, ops.admittedID)
	require.Nil(t, ops.failure)
	require.True(t, repo.sa.Enabled)
}

func TestSetEnabledServiceAccount_RejectsUnconfirmedRead(t *testing.T) {
	for _, sa := range []domain.ServiceAccount{
		{ID: negSaID, AccountID: lcsAcctID},
		{ID: lcsSaID},
	} {
		repo := &lcsRepo{sa: sa}
		ops := &stateChangeOperations{}
		op, err := NewEnableServiceAccountUseCase(repo, ops).Execute(negAuthedCtx(), lcsSaID)
		require.Error(t, err)
		require.Nil(t, op)
		require.False(t, ops.created)
		require.Empty(t, ops.admittedID)
	}
}

type stateChangeOperations struct {
	lcsOps
	probe      *stateChangeProbe
	admittedID string
	claimedID  string
	created    bool
	markedDone bool
	failure    *gstatus.Status
}

func (o *stateChangeOperations) AdmitResourceChange(_ context.Context, op operations.Operation) (kanamerepo.ResourceChange, error) {
	o.admittedID = op.ID
	return o.probe.begin, nil
}

func (o *stateChangeOperations) ClaimForExecution(_ context.Context, id string) (bool, error) {
	o.claimedID = id
	return true, nil
}

func (o *stateChangeOperations) Create(context.Context, operations.Operation) error {
	o.created = true
	return nil
}

func (o *stateChangeOperations) MarkDone(context.Context, string, *anypb.Any) error {
	o.markedDone = true
	return nil
}

func (o *stateChangeOperations) MarkError(_ context.Context, _ string, failure *gstatus.Status) error {
	o.failure = failure
	return nil
}

type stateChangeProbe struct {
	kanamerepo.SemanticAuthorityWriter
	sarepo.WriterIface
	updated        domain.ServiceAccount
	beginErr       error
	auditErr       error
	finishErr      error
	writerActor    domain.Subject
	resourceWorker bool
	target         domain.ResourceRef
	owner          domain.AccountID
	setID          domain.ServiceAccountID
	setEnabled     bool
	steps          []string
	audit          service.AuditEvent
	reply          *anypb.Any
	committed      *anypb.Any
}

func (p *stateChangeProbe) ServiceAccountStateWriter(ctx context.Context, _ domain.ServiceAccountID, _ bool, actor domain.Subject) (kanamerepo.SemanticAuthorityWriter, error) {
	p.writerActor = actor
	p.resourceWorker = operationchange.IsResourceWorker(ctx)
	return p, nil
}

func (p *stateChangeProbe) ExecutePreparedWrite(ctx context.Context, open func(context.Context) (Writer, error), action func(context.Context, Writer) error) error {
	w, err := open(ctx)
	if err != nil {
		return err
	}
	if err := action(ctx, w); err != nil {
		_ = w.Rollback(ctx)
		return err
	}
	return w.Commit(ctx)
}

func (p *stateChangeProbe) begin(_ context.Context, w Writer, target domain.ResourceRef, owner domain.AccountID) (kanamerepo.FinishResourceChange, error) {
	p.steps = append(p.steps, "begin")
	p.target, p.owner = target, owner
	if w != p {
		return nil, kanamerepo.ErrSourceUnconfirmed
	}
	if p.beginErr != nil {
		return nil, p.beginErr
	}
	return func(_ context.Context, reply *anypb.Any) error {
		p.steps = append(p.steps, "finish")
		p.reply = reply
		return p.finishErr
	}, nil
}

func (p *stateChangeProbe) ServiceAccountsW() sarepo.WriterIface { return p }

func (p *stateChangeProbe) SetEnabled(_ context.Context, id domain.ServiceAccountID, enabled bool) (domain.ServiceAccount, error) {
	p.steps = append(p.steps, "set")
	p.setID, p.setEnabled = id, enabled
	return p.updated, nil
}

func (p *stateChangeProbe) EmitAuditEvent(_ context.Context, event service.AuditEvent) error {
	p.steps = append(p.steps, "audit")
	p.audit = event
	return p.auditErr
}

func (p *stateChangeProbe) Commit(context.Context) error {
	p.steps = append(p.steps, "commit")
	p.committed = p.reply
	return nil
}

func (p *stateChangeProbe) Rollback(context.Context) error {
	p.steps = append(p.steps, "rollback")
	p.reply = nil
	return nil
}
