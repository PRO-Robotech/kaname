// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg

import (
	"context"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

type MembershipCommandForTest struct {
	c   *MembershipAccessControl
	cmd *membershipCommand
}

func (c *MembershipAccessControl) AdmitMembershipForTest(ctx context.Context, in domain.MembershipAccessChange) (*MembershipCommandForTest, error) {
	cmd, receipt, err := c.admit(ctx, in)
	if err != nil {
		return nil, err
	}
	if cmd == nil || receipt != nil {
		return nil, accessUnavailable()
	}
	return &MembershipCommandForTest{c, cmd}, nil
}

func (w *MembershipCommandForTest) OperationID() string            { return w.cmd.operation.ID }
func (w *MembershipCommandForTest) Session() domain.HumanSessionID { return w.cmd.login.session }
func (w *MembershipCommandForTest) Complete(ctx context.Context) (*operations.Operation, error) {
	return w.c.complete(context.WithoutCancel(ctx), w.cmd)
}
func (w *MembershipCommandForTest) Execute(ctx context.Context) (*operations.Operation, error) {
	audit := newAuditEventID()
	return w.c.profile.execute(ctx, w.cmd, &audit)
}
func (w *MembershipCommandForTest) Settle(ctx context.Context, cause error) (*operations.Operation, error) {
	return w.c.settle(ctx, w.cmd, cause)
}
