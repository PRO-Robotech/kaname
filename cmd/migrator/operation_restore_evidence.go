// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The protocol, receipt, migration ledger and operations are already locked.
// Hold their dependent relations too. Row digests stay inside the owner
// session, only the single aggregate over all tables is reported. The source
// receipt contains its original OIDs. Local OIDs are never expected to survive
// pg_dump, so the history itself uses only stable keys and logical values.
func operationRestoreEvidence(ctx context.Context, tx pgx.Tx, receipt *operationTransferReceipt, seal pgtype.UUID) (string, error) {
	if receipt == nil || receipt.flushLSN == nil || receipt.targetTimeline != nil || receipt.targetStarted != nil {
		return "", errOperationRestoreMismatch
	}
	if err := verifyTransferDeliveryIdle(ctx, tx); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL TIME ZONE 'UTC';
		SET LOCAL datestyle = 'ISO, YMD';
		SET LOCAL intervalstyle = 'iso_8601';
		SET LOCAL bytea_output = 'hex';
		LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname_reconcile.operation_revocation IN SHARE MODE NOWAIT`); err != nil {
		return "", fmt.Errorf("lock operation history for restore: %w", err)
	}

	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode([]any{"kaname-operation-backup/v1", seal.String(), receipt.scope,
		receipt.source.Timeline, receipt.source.StartedAt.UnixMicro(), receipt.source.Address, receipt.source.Port, *receipt.flushLSN}); err != nil {
		return "", err
	}

	// Each statement streams fixed-width digests, ordered by the primary key.
	// Avoid materializing an entire operation history in memory or string_agg.
	for _, q := range []struct{ table, order string }{
		{"public.goose_db_version", "id"},
		{"kaname.operations", `id COLLATE "C"`},
		{"kaname.operation_admissions", `operation_id COLLATE "C"`},
		{"kaname_reconcile.operation_revocation", `operation_id COLLATE "C"`},
	} {
		if err := enc.Encode(q.table); err != nil {
			return "", err
		}
		rows, err := tx.Query(ctx, `SELECT sha256(convert_to(to_jsonb(t)::text, 'UTF8'))
			FROM ONLY `+q.table+` t ORDER BY `+q.order)
		if err != nil {
			return "", fmt.Errorf("read %s restore history: %w", q.table, err)
		}
		var digest []byte
		count, err := pgx.ForEachRow(rows, []any{&digest}, func() error {
			if len(digest) != sha256.Size {
				return errOperationRestoreMismatch
			}
			_, err := h.Write(digest)
			return err
		})
		if err != nil {
			return "", fmt.Errorf("compare %s restore history: %w", q.table, err)
		}
		if err := enc.Encode(count.RowsAffected()); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
