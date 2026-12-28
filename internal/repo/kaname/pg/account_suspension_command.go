// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type accessCommand struct {
	gate      accountAccessGate
	key       [sha256.Size]byte
	suspend   bool
	expected  int64
	operation operations.Operation
}

func (c *AccountSuspensionControl) ChangeAccountAccess(ctx context.Context, in domain.AccountAccessChange) (*operations.Operation, error) {
	cmd, existing, err := c.admit(ctx, in)
	if err != nil {
		return nil, accessPublicError(err)
	}
	if existing != nil {
		return existing, nil
	}
	// Give the admitted command a bounded execution window and keep the
	// original login if the caller disconnects after admission.
	return c.complete(context.WithoutCancel(ctx), cmd)
}

func accessPublicError(err error) error {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.AlreadyExists, codes.FailedPrecondition, codes.InvalidArgument:
		return err
	}
	return accessUnavailable()
}

func (c *AccountSuspensionControl) admit(ctx context.Context, in domain.AccountAccessChange) (*accessCommand, *operations.Operation, error) {
	if !in.Valid() {
		return nil, nil, status.Error(codes.InvalidArgument, "invalid account access change")
	}
	g, err := c.login(ctx, in.Account, true)
	if err != nil {
		return nil, nil, err
	}
	cmd := &accessCommand{gate: g, key: sha256.Sum256([]byte(in.Key)), suspend: in.Reason == domain.SuspendForAbuse, expected: in.ExpectedRevision}
	var metadata proto.Message = &iamv1.SuspendAccountMetadata{AccountId: string(in.Account)}
	if !cmd.suspend {
		metadata = &iamv1.ResumeAccountMetadata{AccountId: string(in.Account)}
	}
	cmd.operation, err = operations.New(domain.PrefixOperationIAM, "Account access", metadata)
	if err != nil {
		return nil, nil, err
	}
	receipt, err := c.execute(ctx, cmd, nil)
	if err != nil {
		return nil, nil, err
	}
	if receipt.ID != cmd.operation.ID || receipt.Done {
		return nil, receipt, nil
	}
	return cmd, nil, nil
}

// Re-enter through the same admission policy on the primary. The protected
// record independently binds the command to the first operator and session.
func (c *AccountSuspensionControl) execute(ctx context.Context, cmd *accessCommand, auditID *string) (*operations.Operation, error) {
	g := &cmd.gate
	w, err := c.open(ctx, g)
	if err != nil {
		return nil, err
	}
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	var outcome string
	var id *string
	var done bool
	var code *int32
	err = w.tx.QueryRow(ctx, `SELECT outcome,receipt,finished,failure
    FROM kaname.account_access_command($1,$2,$3,$4,$5,$6,$7,$8,$9)`, string(g.actor), string(g.session),
		string(g.state.Account), cmd.key[:], cmd.suspend, cmd.expected, cmd.operation.ID, cmd.operation.Metadata.Value, auditID).Scan(&outcome, &id, &done, &code)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, accessDenied()
	case err != nil:
		return nil, err
	case outcome == "conflict":
		return nil, status.Error(codes.AlreadyExists, "idempotency key already used")
	case outcome == "stale":
		return nil, status.Error(codes.FailedPrecondition, "account state changed")
	case id == nil || *id == "":
		return nil, accessUnavailable()
	case outcome == "existing":
		return minimalOperationReceipt(*id, done, code, false), nil
	case *id != cmd.operation.ID || code != nil || done != (auditID != nil) ||
		(auditID == nil && outcome != "accepted") || (auditID != nil && outcome != "applied"):
		return nil, accessUnavailable()
	}
	if auditID != nil {
		if err = shared.RecordOperationEffect(ctx, w.tx); err != nil {
			return nil, err
		}
	}
	if err = w.Commit(ctx); err != nil {
		return nil, err
	}
	return minimalOperationReceipt(*id, done, nil, false), nil
}

func (c *AccountSuspensionControl) complete(ctx context.Context, cmd *accessCommand) (*operations.Operation, error) {
	auditID := newAuditEventID()
	work, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	work, stop, err := shared.StartOperation(work, c.ops, cmd.operation.ID)
	if err != nil {
		return nil, accessUnavailable()
	}
	defer stop()
	receipt, err := c.execute(work, cmd, &auditID)
	if err == nil {
		return receipt, nil
	}
	// The terminal write resolves against the same attempt on primary.
	// A lost COMMIT reply can leave the protected receipt already complete.
	st := status.New(status.Code(accessPublicError(err)), "account access change not applied").Proto()
	code := st.GetCode()
	cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(work), 5*time.Second)
	markErr := c.ops.MarkError(cleanup, cmd.operation.ID, st)
	cancelCleanup()
	if markErr == nil {
		return minimalOperationReceipt(cmd.operation.ID, true, &code, false), nil
	}
	read, cancelRead := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelRead()
	stored, err := c.receipt(read, cmd.operation.ID, string(cmd.gate.actor))
	if err != nil || !stored.Done {
		return nil, accessUnavailable()
	}
	return stored, nil
}
