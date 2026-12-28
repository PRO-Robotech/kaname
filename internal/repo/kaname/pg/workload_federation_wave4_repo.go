// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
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

func (r *WorkloadFederationRepo) SupportsFederationOperationAdmission() bool { return true }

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

	verifyAuthority := func(tx pgx.Tx) error {
		// Protected-write re-verification on primary PG (kaname#1185, ADR-0008):
		// lock the owning account and verify active status, owner/super_admin
		// authority, and ACR2/WebAuthn freshness before committing any trust mutation.
		var ownerUserID string
		var accountActive bool
		qAcct := tx.QueryRow(ctx, `
SELECT a.owner_user_id,
       EXISTS (SELECT 1 FROM kaname.active_account_ids aa WHERE aa.account_id = a.id)
  FROM kaname.accounts a
 WHERE a.id = $1
   FOR SHARE`, req.AccountID).Scan(&ownerUserID, &accountActive)
		if errors.Is(qAcct, pgx.ErrNoRows) || !accountActive {
			return workloadfed.ErrAuthorityLost
		}
		if qAcct != nil {
			return wrapPgErr(qAcct, "Account", req.AccountID)
		}
		if req.RequireOwnerOnly || req.RequireOwnerOrSuperAdmin {
			var actorActive bool
			qActor := tx.QueryRow(ctx, `
SELECT u.invite_status = 'ACTIVE'
  FROM kaname.users u
 WHERE u.id = $1
   FOR SHARE`, req.ActorUserID).Scan(&actorActive)
			if errors.Is(qActor, pgx.ErrNoRows) || !actorActive {
				return workloadfed.ErrAuthorityLost
			}
			if qActor != nil {
				return wrapPgErr(qActor, "User", req.ActorUserID)
			}
		}
		isOwner := ownerUserID == req.ActorUserID
		if req.RequireOwnerOnly {
			if !isOwner {
				return workloadfed.ErrAuthorityLost
			}
		} else if req.RequireOwnerOrSuperAdmin {
			if !isOwner && req.VerifyAuthorityInTx == nil {
				return workloadfed.ErrAuthorityLost
			}
			if req.VerifyAuthorityInTx != nil {
				if aerr := req.VerifyAuthorityInTx(ctx, isOwner); aerr != nil {
					return workloadfed.ErrAuthorityLost
				}
			}
		}
		if req.VerifyFreshnessInTx != nil {
			if ferr := req.VerifyFreshnessInTx(ctx); ferr != nil {
				return ferr
			}
		}
		return nil
	}
	apply := func(tx pgx.Tx) error {
		switch req.Kind {
		case workloadfed.CommandCreateIssuer:
			if req.Issuer.Purpose == workloadfed.PurposeHumanLogin {
				iss, cerr := createHumanLoginProviderTx(ctx, tx, req.Issuer, req.ActorUserID)
				if cerr != nil {
					return cerr
				}
				outcome = workloadfed.ExternalIssuerCommandOutcome{
					ProviderID:     iss.ID,
					AccountID:      iss.AccountID,
					Purpose:        iss.Purpose,
					State:          iss.State,
					ETag:           iss.ETag,
					ObjectRevision: iss.ObjectRevision,
					ConfigRevision: iss.ConfigRevision,
					TrustEpoch:     iss.TrustEpoch,
				}
			} else {
				// Idempotent replays return before apply, including concurrent replays
				// resolved by the transaction's advisory lock.
				if r.registrationDisabled {
					return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "new WORKLOAD identity provider registrations are disabled")
				}
				iss, pol, cerr := createIssuerWithInitialKeysTx(ctx, tx, req.Issuer, req.Policy, req.InitialKeys, req.ActorUserID)
				if cerr != nil {
					return cerr
				}
				outcome = workloadfed.ExternalIssuerCommandOutcome{
					ProviderID:        iss.ID,
					AccountID:         iss.AccountID,
					Purpose:           iss.Purpose,
					State:             iss.State,
					ETag:              iss.ETag,
					ObjectRevision:    iss.ObjectRevision,
					ConfigRevision:    iss.ConfigRevision,
					TrustEpoch:        iss.TrustEpoch,
					AssertionAudience: iss.AssertionAudience,
					PolicyVersion:     pol.Version,
					PolicyDigest:      pol.Digest,
				}
			}

		case workloadfed.CommandPreparePolicy:
			iss, pol, perr := preparePolicyWithETagTx(ctx, tx, req.Policy, req.ExpectedETag, req.InitialKeys, req.ActorUserID, req.FromLegacyAccountAPI)
			if perr != nil {
				return perr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				AccountID:         iss.AccountID,
				Purpose:           iss.Purpose,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				ConfigRevision:    iss.ConfigRevision,
				TrustEpoch:        iss.TrustEpoch,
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
				AccountID:         iss.AccountID,
				Purpose:           iss.Purpose,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				ConfigRevision:    iss.ConfigRevision,
				TrustEpoch:        iss.TrustEpoch,
				AssertionAudience: iss.AssertionAudience,
				RevokedKeyID:      rev.KeyID,
			}

		case workloadfed.CommandUpdateConfig:
			iss, uerr := updateHumanLoginConfigTx(ctx, tx, req.Issuer, req.ExpectedETag, req.ActorUserID)
			if uerr != nil {
				return uerr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:     iss.ID,
				AccountID:      iss.AccountID,
				Purpose:        iss.Purpose,
				State:          iss.State,
				ETag:           iss.ETag,
				ObjectRevision: iss.ObjectRevision,
				ConfigRevision: iss.ConfigRevision,
				TrustEpoch:     iss.TrustEpoch,
			}

		case workloadfed.CommandEnableIssuer:
			iss, eerr := enableHumanLoginProviderTx(ctx, tx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID, req.HumanLoginRuntimeEnabled)
			if eerr != nil {
				return eerr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:     iss.ID,
				AccountID:      iss.AccountID,
				Purpose:        iss.Purpose,
				State:          iss.State,
				ETag:           iss.ETag,
				ObjectRevision: iss.ObjectRevision,
				ConfigRevision: iss.ConfigRevision,
				TrustEpoch:     iss.TrustEpoch,
			}

		case workloadfed.CommandDisableIssuer:
			iss, derr := disableIssuerWithETagTx(ctx, tx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID, req.FromLegacyAccountAPI)
			if derr != nil {
				return derr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				AccountID:         iss.AccountID,
				Purpose:           iss.Purpose,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				ConfigRevision:    iss.ConfigRevision,
				TrustEpoch:        iss.TrustEpoch,
				AssertionAudience: iss.AssertionAudience,
			}

		case workloadfed.CommandRetireIssuer:
			iss, rerr := retireIssuerWithETagTx(ctx, tx, req.ProviderID, req.AccountID, req.ExpectedETag, req.ActorUserID, req.FromLegacyAccountAPI)
			if rerr != nil {
				return rerr
			}
			outcome = workloadfed.ExternalIssuerCommandOutcome{
				ProviderID:        iss.ID,
				AccountID:         iss.AccountID,
				Purpose:           iss.Purpose,
				State:             iss.State,
				ETag:              iss.ETag,
				ObjectRevision:    iss.ObjectRevision,
				ConfigRevision:    iss.ConfigRevision,
				TrustEpoch:        iss.TrustEpoch,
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
	}

	var mutationErr error
	err = pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if req.AdmitOperation == nil {
			if err := verifyAuthority(tx); err != nil {
				return err
			}
		}
		if req.HasIdempotencyKey {
			lockScope := req.AccountID + ":" + req.ActorUserID
			keyHex := hex.EncodeToString(req.RequestKey[:])
			if _, lerr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, lockScope, keyHex); lerr != nil {
				return wrapPgErr(lerr, "ExternalIssuerCommandIdempotency", req.AccountID)
			}
			var savedOpID string
			var savedDigest []byte
			var savedLegacySurface bool
			qerr := tx.QueryRow(ctx, `
SELECT i.operation_id, i.request_digest,
       o.metadata_type = 'type.googleapis.com/kaname.cloud.iam.v1.UpdateAccountMetadata'
  FROM kaname.external_issuer_command_idempotency i
  JOIN kaname.operations o ON o.id = i.operation_id
 WHERE i.account_id = $1 AND i.actor_user_id = $2 AND i.request_key = $3
   FOR UPDATE OF i`, req.AccountID, req.ActorUserID, req.RequestKey[:]).Scan(&savedOpID, &savedDigest, &savedLegacySurface)
			switch {
			case qerr == nil:
				if req.AdmitOperation != nil {
					if err := verifyAuthority(tx); err != nil {
						return err
					}
				}
				if len(savedDigest) != len(req.RequestDigest) || !req.MatchesRequestDigest([32]byte(savedDigest), savedLegacySurface == req.FromLegacyAccountAPI) {
					return workloadfed.ErrIdempotencyConflict
				}
				existingOpID = savedOpID
				return nil
			case !errors.Is(qerr, pgx.ErrNoRows):
				return wrapPgErr(qerr, "ExternalIssuerCommandIdempotency", req.AccountID)
			}
		}

		if req.AdmitOperation == nil {
			return apply(tx)
		}
		if err := req.AdmitOperation(context.WithValue(ctx, federationAdmissionTransaction{}, tx)); err != nil {
			return err
		}
		// Roll back the write and audit on failure while keeping the admitted
		// operation available for the API's existing terminal error receipt.
		mutationErr = pgx.BeginFunc(ctx, tx, func(writeTx pgx.Tx) error {
			if err := verifyAuthority(writeTx); err != nil {
				return err
			}
			return apply(writeTx)
		})
		return nil
	})
	if err == nil {
		err = mutationErr
	}
	return outcome, existingOpID, err
}
