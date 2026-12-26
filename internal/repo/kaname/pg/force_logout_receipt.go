// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
)

// FinishForceLogout competes with the existing Cancel CAS, including Cancel
// on an older replica. Lock the operation last, under the writer's lock_timeout.
// The caller must roll the entire session transaction back on a lost race.
func (w *forceLogoutSessionWriter) FinishForceLogout(ctx context.Context, op operations.Operation) error {
	if !op.Done || op.ID == "" || op.Principal.ID == "" || !op.Metadata.MessageIs(&iamv1.ForceLogoutMetadata{}) {
		return iamerr.ErrInvalidArg
	}
	var responseType, errorMessage *string
	var response []byte
	var errorCode *int32
	switch {
	case op.Error == nil && op.Response.MessageIs(&iamv1.ForceLogoutResult{}):
		responseType, response = &op.Response.TypeUrl, op.Response.Value
	case op.Response == nil && op.Error != nil && op.Error.Code == int32(codes.Unavailable) && len(op.Error.Details) == 0:
		errorCode, errorMessage = &op.Error.Code, &op.Error.Message
	default:
		return iamerr.ErrInvalidArg
	}
	tag, err := w.tx.Exec(ctx, `UPDATE ONLY kaname.operations
 SET done=true, modified_at=clock_timestamp(), response_type=$7, response_data=$8,
     error_code=$9, error_message=$10
 WHERE id=$1 AND created_at=$2 AND principal_type=$3 AND principal_id=$4
   AND metadata_type=$5 AND metadata_data=$6 AND NOT done
   AND error_code IS NULL AND response_type IS NULL`,
		op.ID, op.CreatedAt, op.Principal.Type, op.Principal.ID, op.Metadata.TypeUrl, op.Metadata.Value,
		responseType, response, errorCode, errorMessage)
	if err != nil {
		return mapErr(err, "HumanSession.FinishForceLogout", "")
	}
	if tag.RowsAffected() != 1 {
		return operations.ErrAlreadyDone
	}
	return nil
}
