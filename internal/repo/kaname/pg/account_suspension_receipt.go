// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// An operator may poll their own command while ordinary resource access is
// suspended. No details, historical payloads or cancellation rights follow.
func (c *AccountSuspensionControl) receipt(ctx context.Context, id, person string) (*operations.Operation, error) {
	var target string
	err := c.writers.repo.master.QueryRow(ctx, `SELECT target FROM kaname.account_access_receipt_target($1,$2)`, person, id).Scan(&target)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, operations.ErrNotFound
	}
	if err != nil {
		return nil, unavailableOperationProof()
	}
	g, err := c.login(ctx, domain.AccountID(target), true)
	if err != nil || string(g.actor) != person {
		if status.Code(err) == codes.Unavailable {
			return nil, unavailableOperationProof()
		}
		return nil, operations.ErrNotFound
	}
	w, err := c.open(ctx, &g)
	if err != nil {
		if status.Code(err) == codes.PermissionDenied {
			return nil, operations.ErrNotFound
		}
		return nil, unavailableOperationProof()
	}
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	var done bool
	var code *int32
	err = w.tx.QueryRow(ctx, `SELECT o.done,o.error_code FROM ONLY kaname.operations o
 JOIN kaname.account_access_receipt_target($1,$2) c ON c.issued_at=o.created_at
 WHERE o.id=$2 AND o.principal_type='user' AND o.principal_id=$1
 AND c.target=$3 AND c.instance=$4 AND o.account_id=c.target AND o.resource_id=c.target
 AND c.kind=o.metadata_type AND c.digest=sha256(o.metadata_data)`, person, id, target, g.generation).Scan(&done, &code)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, operations.ErrNotFound
	}
	if err != nil {
		return nil, unavailableOperationProof()
	}
	return minimalOperationReceipt(id, done, code, false), nil
}
