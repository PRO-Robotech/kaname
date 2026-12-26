// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// SecretSweepTarget identifies a credential-bearing response type and its
// top-level secret fields. ResponseType is the complete Any type URL.
type SecretSweepTarget struct {
	ResponseType string
	Fields       []string
}

type SecretSweepSpec struct {
	Targets []SecretSweepTarget
	// Settled must exceed the time a recipient can spend collecting the credential.
	Settled time.Duration
	// Window optionally limits the age of responses. Zero covers all settled rows.
	Window time.Duration
	// Limit is the maximum number of candidates read per target in one pass.
	Limit int
}

type SecretSweepResult struct {
	Scanned     int
	Redacted    int
	NeedsReview int
}

const (
	secretResponseChecked     int16 = 1
	secretResponseNeedsReview int16 = 2
)

// secretResponsePending must match the predicate of the pending response index.
// A legacy writer may replace the source while leaving its old check in place.
const secretResponsePending = `(secret_response_state IS NULL OR secret_response_state NOT IN (1, 2)
	OR secret_response_id IS DISTINCT FROM id
	OR secret_response_type IS DISTINCT FROM response_type
	OR secret_response_at IS DISTINCT FROM modified_at
	OR secret_response_hash IS DISTINCT FROM pg_catalog.sha256(response_data))`

// SweepStrandedSecrets inspects up to Limit pending settled responses per target.
// PostgreSQL retains completed checks for every replica. A response change
// invalidates its check, and compare-and-set fences out a stale sweep result.
func (r *OpsResponseRedactor) SweepStrandedSecrets(ctx context.Context, spec SecretSweepSpec) (SecretSweepResult, error) {
	var out SecretSweepResult
	if r.pool == nil {
		return out, fmt.Errorf("ops secret sweep: nil pool")
	}
	if spec.Limit <= 0 || spec.Settled <= 0 || spec.Window < 0 {
		return out, fmt.Errorf("ops secret sweep: settled and limit must be positive and window nonnegative")
	}
	// Use the primary's time for both edges. Keep the same bounds when
	// applying a result so it cannot age out between inspection and write.
	var observedAt time.Time
	if err := r.pool.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&observedAt); err != nil {
		return out, fmt.Errorf("ops secret sweep: read database time: %w", err)
	}
	settledBefore := observedAt.Add(-spec.Settled)
	var newerThan *time.Time
	if spec.Window > 0 {
		oldest := observedAt.Add(-spec.Window)
		newerThan = &oldest
	}

	table := pgx.Identifier{r.schema, "operations"}.Sanitize()
	protocol := pgx.Identifier{r.schema, "delivery_protocol"}.Sanitize()
	listSQL := fmt.Sprintf(`
		SELECT id, modified_at, response_data
		FROM %s
		WHERE done AND response_type IS NOT NULL AND response_data IS NOT NULL
		  AND response_type = $1 AND %s
		  AND modified_at < $2
		  AND ($3::timestamptz IS NULL OR modified_at > $3)
		  AND EXISTS (SELECT FROM %s WHERE singleton AND NOT response_review_pending)
		ORDER BY modified_at, id
		LIMIT $4
		FOR NO KEY UPDATE SKIP LOCKED`, table, secretResponsePending, protocol)
	// Lock the operation first, then recheck the protocol with a shared lock.
	// Selection and protobuf decoding do not hold the protocol lock.
	applySQL := fmt.Sprintf(`
		WITH available AS MATERIALIZED (
			SELECT id
			FROM %s
			WHERE id = $1 AND done AND response_type = $2 AND modified_at = $3
			  AND %s
			  AND pg_catalog.sha256(response_data) = $4
			  AND modified_at < $7
			  AND ($8::timestamptz IS NULL OR modified_at > $8)
			FOR NO KEY UPDATE SKIP LOCKED
		), enabled AS MATERIALIZED (
			SELECT available.id
			FROM available CROSS JOIN %s AS protocol
			WHERE protocol.singleton AND NOT protocol.response_review_pending
			FOR SHARE OF protocol SKIP LOCKED
		)
		UPDATE %s AS op
		SET response_data = COALESCE($5::bytea, op.response_data), secret_response_state = $6,
		    secret_response_id = op.id, secret_response_type = op.response_type,
		    secret_response_at = op.modified_at,
		    secret_response_hash = pg_catalog.sha256(COALESCE($5::bytea, op.response_data))
		FROM enabled
		WHERE op.id = enabled.id`, table, secretResponsePending, protocol, table)

	var applyErr error
	for _, target := range spec.Targets {
		if target.ResponseType == "" || len(target.Fields) == 0 {
			continue
		}
		candidates, err := r.listSweepCandidates(ctx, listSQL, target.ResponseType, settledBefore, newerThan, spec.Limit)
		if err != nil {
			return out, err
		}
		out.Scanned += len(candidates)
		for _, candidate := range candidates {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			cleaned, err := redactOperationResponse(candidate.typeURL, candidate.data, target.Fields)
			state := secretResponseChecked
			if err != nil {
				// Keep the opaque response intact for investigation. Its
				// durable state allows other operations to keep moving.
				state = secretResponseNeedsReview
			}
			digest := sha256.Sum256(candidate.data)
			tag, err := r.pool.Exec(ctx, applySQL, candidate.id, candidate.typeURL, candidate.modifiedAt,
				digest[:], cleaned, state, settledBefore, newerThan)
			if err != nil {
				if ctx.Err() != nil {
					return out, ctx.Err()
				}
				if applyErr == nil {
					applyErr = fmt.Errorf("ops secret sweep: update response: %w", err)
				}
				continue
			}
			if tag.RowsAffected() != 1 {
				continue
			}
			if cleaned != nil {
				out.Redacted++
			}
			if state == secretResponseNeedsReview {
				out.NeedsReview++
			}
		}
	}
	return out, applyErr
}

func (r *OpsResponseRedactor) listSweepCandidates(
	ctx context.Context, listSQL, typeURL string, settledBefore time.Time, newerThan *time.Time, limit int,
) ([]operationResponse, error) {
	rows, err := r.pool.Query(ctx, listSQL, typeURL, settledBefore, newerThan, limit)
	if err != nil {
		return nil, fmt.Errorf("ops secret sweep: select responses: %w", err)
	}
	// End the selection statement and release its row locks before decoding.
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (operationResponse, error) {
		candidate := operationResponse{typeURL: typeURL}
		err := row.Scan(&candidate.id, &candidate.modifiedAt, &candidate.data)
		return candidate, err
	})
	if err != nil {
		return nil, fmt.Errorf("ops secret sweep: read responses: %w", err)
	}
	return candidates, nil
}
