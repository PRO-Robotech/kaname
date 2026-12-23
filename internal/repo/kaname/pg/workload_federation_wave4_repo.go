// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// LookupExternalIssuerCommandIdempotency checks whether (accountID, actorUserID,
// requestKey) has already committed an Operation for an external_issuer_change
// command (ADR-0006, FR-IAM-23).
func (r *WorkloadFederationRepo) LookupExternalIssuerCommandIdempotency(
	ctx context.Context,
	accountID, actorUserID string,
	requestKey [32]byte,
) (operationID string, requestDigest [32]byte, found bool, err error) {
	var rawDigest []byte
	qerr := r.pool.QueryRow(ctx, `
SELECT operation_id, request_digest
  FROM kaname.external_issuer_command_idempotency
 WHERE account_id = $1 AND actor_user_id = $2 AND request_key = $3`,
		accountID, actorUserID, requestKey[:]).Scan(&operationID, &rawDigest)
	if errors.Is(qerr, pgx.ErrNoRows) {
		return "", requestDigest, false, nil
	}
	if qerr != nil {
		return "", requestDigest, false, wrapPgErr(qerr, "ExternalIssuerCommandIdempotency", accountID)
	}
	if len(rawDigest) == len(requestDigest) {
		copy(requestDigest[:], rawDigest)
	}
	return operationID, requestDigest, true, nil
}

// ExecuteExternalIssuerCommandAtomic executes an external_issuer_change command,
// writes its audit/invalidation events, marks the pre-created Operation done in
// kaname.operations, and persists the optional idempotency record in ONE atomic
// PostgreSQL transaction (ADR-0006, FR-IAM-23).
//
// If a concurrent call with the same (accountID, actorUserID, requestKey) won
// the race, no issuer state is mutated: matching requestDigest returns
// existingOpID (non-empty) and mismatched requestDigest returns
// workloadfed.ErrIdempotencyConflict.
func (r *WorkloadFederationRepo) ExecuteExternalIssuerCommandAtomic(
	ctx context.Context,
	req workloadfed.ExternalIssuerCommandRequest,
	buildResponse func(workloadfed.ExternalIssuerCommandOutcome) (respType string, respData []byte, err error),
) (outcome workloadfed.ExternalIssuerCommandOutcome, existingOpID string, err error) {
	if req.AccountID == "" || req.ActorUserID == "" || req.OperationID == "" || buildResponse == nil {
		return outcome, "", workloadfed.ErrInvalidArgument
	}

	err = pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if req.HasIdempotencyKey {
			lockScope := req.AccountID + ":" + req.ActorUserID
			keyHex := hex.EncodeToString(req.RequestKey[:])
			if _, lerr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, lockScope, keyHex); lerr != nil {
				return wrapPgErr(lerr, "ExternalIssuerCommandIdempotency", req.AccountID)
			}
			var savedOpID string
			var savedDigest []byte
			qerr := tx.QueryRow(ctx, `
SELECT operation_id, request_digest
  FROM kaname.external_issuer_command_idempotency
 WHERE account_id = $1 AND actor_user_id = $2 AND request_key = $3
   FOR UPDATE`, req.AccountID, req.ActorUserID, req.RequestKey[:]).Scan(&savedOpID, &savedDigest)
			switch {
			case qerr == nil:
				if !bytes.Equal(savedDigest, req.RequestDigest[:]) {
					return workloadfed.ErrIdempotencyConflict
				}
				existingOpID = savedOpID
				return nil
			case !errors.Is(qerr, pgx.ErrNoRows):
				return wrapPgErr(qerr, "ExternalIssuerCommandIdempotency", req.AccountID)
			}
		}

		switch req.Kind {
		case workloadfed.CommandCreateIssuer:
			iss, pol, cerr := createIssuerWithInitialKeysTx(ctx, tx, req.Issuer, req.Policy, req.InitialKeys, req.ActorUserID)
			if cerr != nil {
				return cerr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				AssertionAudience: iss.AssertionAudience,
				PolicyVersion:     pol.Version,
				PolicyDigest:      pol.Digest,
			}

		case workloadfed.CommandPreparePolicy:
			iss, pol, perr := preparePolicyWithETagTx(ctx, tx, req.Policy, req.ExpectedETag, req.InitialKeys, req.ActorUserID)
			if perr != nil {
				return perr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				AssertionAudience: iss.AssertionAudience,
				PolicyVersion:     pol.Version,
				PolicyDigest:      pol.Digest,
			}

		case workloadfed.CommandRevokeKey:
			iss, rev, rerr := revokeIssuerKeyWithETagTx(
				ctx, tx, req.ProviderID, req.AccountID, req.KeyID, req.Reason, req.ExpectedETag, req.ActorUserID, req.RetainPeriod,
			)
			if rerr != nil {
				return rerr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				AssertionAudience: iss.AssertionAudience,
				RevokedKeyID:      rev.KeyID,
			}

		case workloadfed.CommandDisableIssuer:
			iss, derr := disableIssuerWithETagTx(ctx, tx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID)
			if derr != nil {
				return derr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				AssertionAudience: iss.AssertionAudience,
			}

		case workloadfed.CommandRetireIssuer:
			iss, rerr := retireIssuerWithETagTx(ctx, tx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID)
			if rerr != nil {
				return rerr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				AssertionAudience: iss.AssertionAudience,
			}

		default:
			return workloadfed.ErrInvalidArgument
		}

		respType, respData, berr := buildResponse(outcome)
		if berr != nil {
			return fmt.Errorf("workloadfed: build operation response: %w", berr)
		}

		tag, uerr := tx.Exec(ctx, `
UPDATE kaname.operations
   SET done = true,
       modified_at = $2,
       response_type = $3,
       response_data = $4
 WHERE id = $1 AND done = false`, req.OperationID, time.Now().UTC(), respType, respData)
		if uerr != nil {
			return wrapPgErr(uerr, "Operation", req.OperationID)
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("workloadfed: operation %s could not be marked done atomically", req.OperationID)
		}

		if req.HasIdempotencyKey {
			if _, ierr := tx.Exec(ctx, `
INSERT INTO kaname.external_issuer_command_idempotency (
    account_id, actor_user_id, request_key, command_kind, request_digest, operation_id
) VALUES ($1, $2, $3, $4, $5, $6)`,
				req.AccountID, req.ActorUserID, req.RequestKey[:], string(req.Kind), req.RequestDigest[:], req.OperationID,
			); ierr != nil {
				return wrapPgErr(ierr, "ExternalIssuerCommandIdempotency", req.OperationID)
			}
		}
		return nil
	})
	return outcome, existingOpID, err
}
