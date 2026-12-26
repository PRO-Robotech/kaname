// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package oauthquota

import (
	"context"
	"time"
)

const (
	cleanupInterval   = time.Second
	maxCleanupBatches = 16
)

// RunCleanup reclaims expired keys in short transactions. Replicas can clean
// concurrently and skip rows being changed by an exchange or another cleaner.
func (s *Store) RunCleanup(ctx context.Context) {
	ticks := time.NewTicker(cleanupInterval)
	defer ticks.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
			for range maxCleanupBatches {
				count, err := s.cleanup(ctx)
				if err != nil {
					if ctx.Err() == nil {
						s.logger.WarnContext(ctx, "could not clean expired OAuth quota", "error", err)
					}
					break
				}
				if count < cleanupBatch {
					break
				}
			}
		}
	}
}

func (s *Store) cleanup(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var count int
	err := s.pool.QueryRow(ctx, `
		WITH pace_keys AS MATERIALIZED (
			SELECT axis, key_digest FROM kaname.oauth_quota_pace
			WHERE expires_at <= statement_timestamp()
			ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED
		), pace_deleted AS (
			DELETE FROM kaname.oauth_quota_pace p USING pace_keys k
			WHERE p.axis = k.axis AND p.key_digest = k.key_digest RETURNING 1
		), proof_keys AS MATERIALIZED (
			SELECT key_digest FROM kaname.oauth_quota_failed_proofs
			WHERE expires_at <= statement_timestamp()
			ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED
		), proofs_deleted AS (
			DELETE FROM kaname.oauth_quota_failed_proofs p USING proof_keys k
			WHERE p.key_digest = k.key_digest RETURNING 1
		)
		SELECT greatest((SELECT count(*) FROM pace_deleted), (SELECT count(*) FROM proofs_deleted))::integer`,
		cleanupBatch).Scan(&count)
	if err != nil {
		return 0, databaseError(ctx, err)
	}
	return count, nil
}
