// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto/toproto"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/anypb"
)

// applyOwnerResetSecondFactor runs the owner-held effect on a signed GLOBAL
// identity participant transaction. Its caller owns the transaction and the
// pending operation. The public signed writers use their separate executor.
func applyOwnerResetSecondFactor(ctx context.Context, tx pgx.Tx, pending operations.Operation,
	publication PublicationAuthorityBundle, auditID domain.AuditEventID,
) (time.Time, *anypb.Any, error) {
	caller, metadata, err := resetSecondFactorCaller(ctx, pending)
	if err != nil {
		return time.Time{}, nil, err
	}
	if _, err = tx.Exec(ctx, `SELECT kaname.authority_protocol_require_owner()`); err != nil {
		return time.Time{}, nil, err
	}
	var nonce string
	if err = tx.QueryRow(ctx, `SELECT kaname.authority_protocol_attestation()->>'nonce'`).Scan(&nonce); err != nil {
		return time.Time{}, nil, err
	}
	image, err := resetSecondFactorUserResponse(ctx, tx, metadata)
	if err != nil {
		return time.Time{}, nil, err
	}
	var at time.Time
	err = tx.QueryRow(ctx, `SELECT kaname._authority_reset_second_factor_effect_v1(
		$1::text::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		nonce, caller.Type, caller.ID, metadata.GetUserId(), pending.ID, pending.Metadata.Value,
		publication.Revision, publication.Digest, string(auditID), pending.CreatedAt, image.xmin, image.ctid, image.response.Value).Scan(&at)
	if err != nil {
		return time.Time{}, nil, err
	}
	return at, image.response, nil
}

func resetSecondFactorCaller(ctx context.Context, pending operations.Operation) (operations.Principal, *iamv1.ResetSecondFactorMetadata, error) {
	caller, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return operations.Principal{}, nil, err
	}
	if caller.Type != pending.Principal.Type || caller.ID != pending.Principal.ID || caller.ID != pending.CreatedBy {
		return operations.Principal{}, nil, authzguard.PermissionDenied()
	}
	metadata, err := operations.MetadataFor[*iamv1.ResetSecondFactorMetadata](&pending)
	if err != nil || !nativeQuestionToken(metadata.GetUserId()) ||
		(pending.ResourceID != "" && pending.ResourceID != metadata.GetUserId()) ||
		pending.ID == "" || pending.CreatedAt.IsZero() || pending.Done || pending.Error != nil || pending.Response != nil {
		return operations.Principal{}, nil, iamerr.ErrFailedPrecondition
	}
	return caller, metadata, nil
}

type resetSecondFactorResponseImage struct {
	response   *anypb.Any
	xmin, ctid string
}

func resetSecondFactorUserResponse(ctx context.Context, q rowQuerier, metadata *iamv1.ResetSecondFactorMetadata) (resetSecondFactorResponseImage, error) {
	// Encode the existing public response from one row version. The effect
	// holds that row and compares these coordinates before touching the factor.
	var image resetSecondFactorResponseImage
	var target domain.User
	err := scanUserInto(q.QueryRow(ctx, `SELECT `+userCols+`,xmin::text,ctid::text FROM ONLY kaname.users WHERE id=$1`,
		metadata.GetUserId()), &target, &image.xmin, &image.ctid)
	if errors.Is(err, pgx.ErrNoRows) {
		return resetSecondFactorResponseImage{}, iamerr.ErrNotFound
	}
	if err != nil {
		return resetSecondFactorResponseImage{}, err
	}
	if string(target.AccountID) != metadata.GetAccountId() {
		return resetSecondFactorResponseImage{}, kaname.ErrSourceUnconfirmed
	}
	image.response, err = toproto.MarshalUserOperationResponse(target)
	return image, err
}
