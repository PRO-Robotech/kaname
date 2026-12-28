// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/anypb"
)

// ResetSecondFactorWriter requires an explicitly enrolled executor LOGIN.
// The primary supplies only the canonical response image and durable readback.
type ResetSecondFactorWriter struct {
	primary     *Repository
	seat        *Repository
	bundle      *granteffect.Bundle
	full        *PublicationAuthorityBundle
	runtimeOID  uint32
	runtimeName string
}

var _ kaname.SignedSecondFactorResetWriter = (*ResetSecondFactorWriter)(nil)

// StagedResetSecondFactorWriter uses the Gen1 entry points selected at construction.
type StagedResetSecondFactorWriter = ResetSecondFactorWriter

const stagedResetSecondFactorReadinessSQL = `SELECT current_user=session_user AND
		kaname.authority_reset_second_factor_staged_ready_v1($1::oid,$2,$3,$4,$5)`

func NewStagedResetSecondFactorWriter(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*StagedResetSecondFactorWriter, error) {
	if primary == nil || seat == nil || primary.master == nil || seat.master == nil || primary.master == seat.master ||
		primary.fullContract != nil || seat.fullContract != nil || seat.slave != nil || !sameAuthorityEndpoint(primary, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	w := &StagedResetSecondFactorWriter{primary: primary, seat: seat, bundle: bundle}
	if err := primary.master.QueryRow(ctx, `SELECT r.oid,r.rolname::text FROM pg_catalog.pg_roles r
		WHERE r.rolname=session_user AND current_user=session_user`).Scan(&w.runtimeOID, &w.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	id := bundle.Identity()
	var ready bool
	if err := seat.master.QueryRow(ctx, stagedResetSecondFactorReadinessSQL,
		w.runtimeOID, w.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&ready); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return w, nil
}

// CreateOperation records a pending reset under the same typed ACR check used
// for execution. The stored operation and its subsequent result are distinct
// transactions, with the pending identity immutable between them.
func (w *ResetSecondFactorWriter) CreateOperation(ctx context.Context, pending operations.Operation) error {
	caller, metadata, err := resetSecondFactorCaller(ctx, pending)
	if err != nil {
		return err
	}
	if err := w.confirmRequestPin(ctx); err != nil {
		return err
	}
	id := w.bundle.Identity()
	query := `SELECT kaname.authority_reset_second_factor_staged_create_v1($1::oid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`
	args := []any{w.runtimeOID, w.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion,
		metadata.GetUserId(), metadata.GetAccountId(), pending.ID, pending.Metadata.Value, caller.Type, caller.ID,
		caller.DisplayName, pending.CreatedAt}
	if w.full != nil {
		query = `SELECT kaname.authority_reset_second_factor_full_create_v1($1::oid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`
		args = append(args, w.full.Revision, w.full.Digest)
	}
	err = pgx.BeginTxFunc(ctx, w.seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		return insertSignedUserOperation(ctx, tx, query, args...)
	})
	return resetSecondFactorRuntimeError(err)
}

// ApplyOperation holds the exact pending command and rechecks live platform
// authority. The effect, typed response and attempt proof commit together.
func (w *ResetSecondFactorWriter) ApplyOperation(ctx context.Context, pending operations.Operation) (time.Time, *anypb.Any, error) {
	caller, metadata, err := resetSecondFactorCaller(ctx, pending)
	if err != nil {
		return time.Time{}, nil, err
	}
	if err := w.confirmRequestPin(ctx); err != nil {
		return time.Time{}, nil, err
	}
	at, receipt, err := w.primary.readResetSecondFactorCompletion(ctx, pending, w.full)
	if err != nil || receipt != nil {
		return at, receipt, resetSecondFactorRuntimeError(err)
	}
	image, err := resetSecondFactorUserResponse(ctx, w.primary.master, metadata)
	if err != nil {
		return time.Time{}, nil, resetSecondFactorRuntimeError(err)
	}
	id := w.bundle.Identity()
	at = time.Time{}
	query := `SELECT kaname.authority_reset_second_factor_staged_apply_v1($1::oid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`
	args := []any{w.runtimeOID, w.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion,
		metadata.GetUserId(), pending.ID, pending.Metadata.Value, caller.Type, caller.ID,
		newAuditEventID(), pending.CreatedAt, image.xmin, image.ctid, image.response.Value}
	if w.full != nil {
		query = `SELECT kaname.authority_reset_second_factor_full_apply_v1($1::oid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`
		args = append(args, w.full.Revision, w.full.Digest)
	}
	err = pgx.BeginTxFunc(ctx, w.seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, query, args...).Scan(&at); err != nil {
			return err
		}
		return shared.RecordOperationEffect(ctx, tx)
	})
	if err != nil {
		// A competing attempt or a lost commit acknowledgement can leave the
		// original result durably complete. The read certifies only this ID.
		if completedAt, prior, readErr := w.primary.readResetSecondFactorCompletion(ctx, pending, w.full); readErr == nil && prior != nil {
			return completedAt, prior, nil
		}
		return time.Time{}, nil, resetSecondFactorRuntimeError(err)
	}
	return at, image.response, nil
}

func resetSecondFactorRuntimeError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P1036", "42883":
			return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
		case "42501":
			switch pgErr.ConstraintName {
			case "reset_second_factor_actor", "reset_second_factor_operation":
				return errors.Join(iamerr.ErrPermissionDenied, err)
			case "reset_second_factor_preflight", "reset_second_factor_publication", "reset_second_factor_full_pin", "reset_second_factor_custody":
				return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
			}
			if pgErr.Routine == "aclcheck_error" {
				return errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
			}
		case "55000":
			if pgErr.ConstraintName == "reset_second_factor_not_enrolled" {
				return errors.Join(kaname.ErrSecondFactorNotEnrolled, err)
			}
		case "P0002":
			return errors.Join(iamerr.ErrNotFound, err)
		}
	}
	return mapErr(err, "", "")
}

// ResetSecondFactorCompletion reads the original, protected result from the
// primary. It can confirm a successful commit even with a stale pending copy
// of the Operation, and it never derives a successful reset from User state.
func (r *Repository) ResetSecondFactorCompletion(ctx context.Context, pending operations.Operation) (*anypb.Any, error) {
	_, response, err := r.readResetSecondFactorCompletion(ctx, pending, nil)
	return response, err
}

func (r *Repository) readResetSecondFactorCompletion(ctx context.Context, pending operations.Operation, full *PublicationAuthorityBundle) (time.Time, *anypb.Any, error) {
	if r == nil || r.master == nil {
		return time.Time{}, nil, kaname.ErrSemanticIdentityUnavailable
	}
	metadata, err := operations.MetadataFor[*iamv1.ResetSecondFactorMetadata](&pending)
	if err != nil {
		return time.Time{}, nil, err
	}
	var completedAt time.Time
	var response anypb.Any
	query := `SELECT modified_at,response_type,response_data FROM ONLY kaname.operations o
		WHERE o.id=$1 AND o.created_at=$2 AND o.principal_id=$3 AND o.principal_type=$4
		  AND o.metadata_type=$5 AND o.metadata_data=$6 AND o.resource_id=$7 AND o.account_id IS NOT DISTINCT FROM nullif($8,'')
		  AND o.description=$9 AND o.created_by=$10
		  AND o.signed_second_factor_reset AND o.second_factor_reset_audit_id IS NOT NULL AND o.done AND o.error_code IS NULL`
	args := []any{pending.ID, pending.CreatedAt, pending.Principal.ID, pending.Principal.Type,
		pending.Metadata.TypeUrl, pending.Metadata.Value, metadata.GetUserId(), metadata.GetAccountId(), pending.Description, pending.CreatedBy}
	if full != nil {
		id := full.Bundle.Identity()
		query += ` AND o.second_factor_reset_full_pin=jsonb_build_array($11::text,$12::text,$13::text,$14::bigint,$15::text)`
		args = append(args, id.ModelID, id.CatalogID, id.ProjectorVersion, full.Revision, full.Digest)
	}
	err = r.master.QueryRow(ctx, query, args...).Scan(&completedAt, &response.TypeUrl, &response.Value)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil, nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42703" {
		// The previous schema cannot certify this effect.
		return time.Time{}, nil, nil
	}
	if err != nil {
		return time.Time{}, nil, err
	}
	var user iamv1.User
	if err := response.UnmarshalTo(&user); err != nil || user.GetId() != metadata.GetUserId() {
		return time.Time{}, nil, kaname.ErrSourceUnconfirmed
	}
	return completedAt, &response, nil
}
