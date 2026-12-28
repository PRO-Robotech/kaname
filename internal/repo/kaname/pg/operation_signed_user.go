// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
)

type signedUserReceiptKey struct{}

const reserveSignedUserReceipt = `
WITH expired AS (
 DELETE FROM ONLY kaname.operation_user_reservations WHERE operation_id IN (
  SELECT operation_id FROM ONLY kaname.operation_user_reservations
   WHERE expires_at <= clock_timestamp() ORDER BY expires_at LIMIT 16 FOR UPDATE SKIP LOCKED))
INSERT INTO kaname.operation_user_reservations
 (operation_id,issued_at,principal_type,principal_id,session_id,metadata_type,metadata_digest,
  user_id,generation,proof,expires_at)
SELECT $1,$2,$3,$4,nullif($5,''),$6,sha256($7::bytea),$8,t.generation,$9,clock_timestamp()+interval '1 minute'
 FROM kaname.operation_live_target('iam.user',$8) t
 WHERE t.account_id IS NULL AND t.project_id IS NULL`

// AdmitSignedUserOperation reserves one exact command on the public primary.
// The enrolled writer alone inserts its pending row. Its owner-only trigger
// consumes the reservation and inserts the receipt in that very transaction.
func (r *OperationRepo) AdmitSignedUserOperation(ctx context.Context, op operations.Operation, create func(context.Context, operations.Operation) error) error {
	login, ok, err := authzguard.ResolveOperationLogin(ctx, r.sessions)
	if err != nil {
		return unavailableOperationProof()
	}
	if !ok || !login.Scope.Global || op.ID == "" || op.Done || op.Principal.Type != login.Principal.Type || op.Principal.ID != login.Principal.ID ||
		op.Metadata == nil || !(op.Metadata.MessageIs(&iamv1.UpdateUserMetadata{}) || op.Metadata.MessageIs(&iamv1.ResetSecondFactorMetadata{})) {
		return authzguard.PermissionDenied()
	}
	cmd, ok := shared.OperationCommandAtAdmission(ctx, op.Metadata)
	if !ok || cmd.Object.Type != "iam.user" || cmd.Object.ID != op.ResourceID || op.ResourceID == "" {
		return authzguard.PermissionDenied()
	}
	proof := rand.Text()
	digest := sha256.Sum256([]byte(proof))
	tag, err := r.pool.Exec(ctx, reserveSignedUserReceipt, op.ID, op.CreatedAt, login.Principal.Type, login.Principal.ID, string(login.Session), op.Metadata.TypeUrl, op.Metadata.Value, op.ResourceID, digest[:])
	if err != nil || tag.RowsAffected() != 1 {
		return unavailableOperationProof()
	}
	if err := create(context.WithValue(ctx, signedUserReceiptKey{}, proof), op); err != nil {
		// On abort the trigger's DELETE rolls back too. Expiry also covers a process exit.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_, _ = r.pool.Exec(cleanup, "DELETE FROM ONLY kaname.operation_user_reservations WHERE operation_id=$1 AND proof=$2", op.ID, digest[:])
		return err
	}
	return nil
}

// Passing the nonce cannot authorize the signed writer or mint a receipt.
// An empty setting after the INSERT is mandatory for a public request.
func insertSignedUserOperation(ctx context.Context, tx pgx.Tx, query string, args ...any) error {
	proof, _ := ctx.Value(signedUserReceiptKey{}).(string)
	if proof != "" {
		if _, err := tx.Exec(ctx, "SELECT pg_catalog.set_config('kaname.signed_user_receipt',$1,true)", proof); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, query, args...); err != nil {
		return mapOperationAdmissionErr(err)
	}
	if proof != "" {
		var consumed bool
		err := tx.QueryRow(ctx, "SELECT pg_catalog.current_setting('kaname.signed_user_receipt',true) IS NOT DISTINCT FROM ''").Scan(&consumed)
		if err != nil || !consumed {
			return kaname.ErrSourceUnconfirmed
		}
	}
	return nil
}
