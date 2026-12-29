// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// The local origin intentionally differs on a logical restore. The old
// authority must still be closed, unmodified and tied to the copied receipt.
// A physical restore is a new installation too, not a standby promotion.
func (r operationRestoreRequest) destination(ctx context.Context, conn *pgx.Conn, versions []int64) (string, error) {
	status := r.step == "status"
	options := pgx.TxOptions{IsoLevel: pgx.ReadCommitted}
	if status {
		options = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	}
	tx, err := conn.BeginTx(ctx, options)
	if err != nil {
		return "", fmt.Errorf("begin operation restore: %w", err)
	}
	defer cleanupOperationTransfer(ctx, tx)
	if err := lockOperationTransfer(ctx, tx, status, false); err != nil {
		return "", err
	}
	var s operationTransferState
	if err := operationWriterLedger(ctx, tx, versions, &s.scope.Ledger); err != nil {
		return "", err
	}
	if status {
		return r.status(ctx, tx)
	}

	receipt, err := readOperationTransferReceipt(ctx, tx, r.seal)
	if err != nil {
		return "", err
	}
	if receipt == nil || receipt.flushLSN == nil || receipt.scope.Binding == r.binding ||
		receipt.targetTimeline != nil || receipt.targetStarted != nil {
		return "", errOperationRestoreMismatch
	}
	var local string
	err = tx.QueryRow(ctx, `SELECT d.datname::text,d.oid,d.datdba,
		p.operation_instance::text,p.operation_epoch::text,p.operation_attachment,p.generation::text,
		i.instance_id::text,i.primary_timeline,coalesce(host(inet_server_addr()),''),coalesce(inet_server_port(),0),
		pg_postmaster_start_time(),clock_timestamp(),p.operation_timeline,p.xmin::text,
		p.operation_seal,p.operation_approved_epoch,p.leased,p.pending,p.response_review_pending
		FROM ONLY kaname.delivery_protocol p
		JOIN pg_database d ON d.datname=current_database()
		CROSS JOIN kaname.operation_execution_instance i
		WHERE p.singleton AND p.operation_seal=$1 AND i.primary_timeline COLLATE "C" ~ '^[0-9A-F]{8}$'
			AND i.primary_timeline<>'00000000'`, r.seal).Scan(
		&s.scope.Database, &s.scope.DatabaseOID, &s.scope.OwnerOID,
		&s.scope.Instance, &s.scope.Epoch, &s.scope.Binding, &s.scope.Generation,
		&local, &s.live.Timeline, &s.live.Address, &s.live.Port, &s.live.StartedAt, &s.now,
		&s.timeline, &s.xmin, &s.seal, &s.approvedEpoch, &s.leased, &s.pending, &s.responseReview)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errOperationRestoreMismatch
	}
	if err != nil {
		return "", fmt.Errorf("read isolated destination: %w", err)
	}
	if !s.sealed(r.seal, receipt.source.Timeline) ||
		s.scope.Instance != receipt.scope.Instance || s.scope.Epoch != receipt.scope.Epoch ||
		s.scope.Binding != receipt.scope.Binding || s.scope.Generation != receipt.scope.Generation {
		return "", errOperationRestoreMismatch
	}
	if r.kind == "physical" {
		// A restart of the sealed postmaster is not another endpoint.
		if s.scope != receipt.scope || local != receipt.scope.Instance ||
			(s.live.Address == receipt.source.Address && s.live.Port == receipt.source.Port) {
			return "", errOperationRestoreMismatch
		}
	} else if r.kind != "logical" || local == receipt.scope.Instance {
		return "", errOperationRestoreMismatch
	}
	actual, err := operationRestoreEvidence(ctx, tx, receipt, r.seal)
	if err != nil {
		return "", err
	}
	if actual != r.evidence {
		return "", errOperationRestoreMismatch
	}
	phase := "restore/" + r.kind + "/" + r.binding + "/" + r.evidence + "/" + local + "/" + s.xmin
	token, err := operationTransferReview(phase, r.seal, s, receipt, r.review, r.step == "inspect")
	if err != nil || r.step == "inspect" {
		return token, err
	}
	if r.step != "attach" {
		return "", errOperationRestoreMismatch
	}
	return r.attach(ctx, tx, s, local)
}

func (r operationRestoreRequest) status(ctx context.Context, tx pgx.Tx) (string, error) {
	var attached bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt r
		CROSS JOIN ONLY kaname.delivery_protocol p
		WHERE r.seal=$1 AND r.restore_kind=$2 AND r.restore_evidence=$3 AND r.restore_attachment=$4
			AND p.singleton AND p.operation_seal IS NULL AND p.generation=r.generation
			AND (p.operation_instance,p.operation_epoch,p.operation_attachment,p.operation_timeline)=
				(r.restore_instance,r.restore_epoch,r.restore_attachment,r.target_timeline)
			AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
	)`, r.seal, r.kind, r.evidence, r.binding).Scan(&attached)
	if err != nil {
		return "", fmt.Errorf("read attached operation restore: %w", err)
	}
	if !attached {
		return "", errOperationRestoreMismatch
	}
	return "attached", nil
}

// Evidence was compared with all of these relations locked. Keep the old
// primary sealed. Restarting the launcher still requires the normal pending
// approval and therefore cannot silently release an incomplete restore.
func (r operationRestoreRequest) attach(ctx context.Context, tx pgx.Tx, s operationTransferState, local string) (string, error) {
	var epoch string
	err := tx.QueryRow(ctx, `UPDATE ONLY kaname.delivery_protocol p SET operation_instance=$1::text::uuid,
		operation_epoch=gen_random_uuid(),operation_attachment=$2,operation_timeline=$3,operation_seal=NULL,
		leased=false,pending=true,response_review_pending=true,operation_approved_epoch=NULL
	WHERE p.singleton AND p.xmin::text=$4 AND p.operation_seal=$5
		AND NOT p.leased AND NOT p.pending AND p.response_review_pending AND p.operation_approved_epoch IS NULL
		AND (p.operation_instance,p.operation_epoch)=($6::text::uuid,$7::text::uuid)
		AND ($1::text::uuid,$3::text)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		AND `+operationTransferGuardsSQL+`
	RETURNING p.operation_epoch::text`, local, r.binding, s.live.Timeline, s.xmin, r.seal, s.scope.Instance, s.scope.Epoch).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errOperationRestoreMismatch
	}
	if err != nil {
		return "", fmt.Errorf("bind restored operation writer: %w", err)
	}

	// Preserve the original deadlines and committed effect witnesses. No
	// token from a running attempt survives, even in the hands of a current
	// login. Legacy or quarantined work cannot become an ordinary retry.
	_, err = tx.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_instance=$1::text::uuid,execution_epoch=$2::text::uuid,
			execution_token=CASE WHEN execution_token IS NOT NULL THEN gen_random_uuid() END
		WHERE NOT done AND execution_review IS NULL AND execution_due_at IS NOT NULL
			AND (execution_instance,execution_epoch)=($3::text::uuid,$4::text::uuid)`,
		local, epoch, s.scope.Instance, s.scope.Epoch)
	if err != nil {
		return "", fmt.Errorf("fence restored operation leases: %w", err)
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname_reconcile.operation_transfer_receipt
	SET target_timeline=$1,target_started_at=$2,restore_kind=$3,restore_evidence=$4,
		restore_instance=$5::text::uuid,restore_epoch=$6::text::uuid,restore_attachment=$7
	WHERE seal=$8 AND NOT live_switchover AND flush_lsn IS NOT NULL
		AND target_timeline IS NULL AND target_started_at IS NULL AND restore_kind IS NULL`,
		s.live.Timeline, s.live.StartedAt, r.kind, r.evidence, local, epoch, r.binding, r.seal)
	if err != nil {
		return "", fmt.Errorf("record restore decision: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return "", errOperationRestoreMismatch
	}
	if err := tx.Commit(ctx); err != nil {
		return "", errors.New("restore commit was not confirmed; run restore status with the same destination, seal and evidence")
	}
	return "attached", nil
}
