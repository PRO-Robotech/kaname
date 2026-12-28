// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// OperationResultReader performs the public resource Get under the same
// verified identity. It must include the resource's own field restrictions.
type OperationResultReader func(context.Context, domain.ResourceRef) (proto.Message, error)

// FederationOperationResultReader reads the provider through the requested
// public view, with the caller's current account and SAKey.List permissions.
type FederationOperationResultReader func(ctx context.Context, accountID, providerID string, accountView bool) (proto.Message, error)
type operationPrimaryRead struct{}

type operationResultTarget struct {
	object                       domain.ResourceRef
	generation, account, project string
}

// An ID and type identify a candidate, never the right to see it.
// The resource and both ancestors must still agree after the Get decision.
const liveResultSQL = `
 FROM ONLY kaname.operations o
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 JOIN LATERAL kaname.operation_live_target(a.target_type,a.target_id) t
   ON (t.generation,t.account_id,t.account_generation,t.project_id,t.project_generation)
     IS NOT DISTINCT FROM
      (a.target_generation,a.account_id,a.account_generation,a.project_id,a.project_generation)
 WHERE NOT a.mirror AND a.target_generation IS NOT NULL AND ` + operationOwnerPredicate

// The common outcome remains useful on loss of the read grant, during
// an outage, after deletion and for an unidentified person behind a machine.
func (r *operationOwnerReads) withResult(ctx context.Context, args pgx.NamedArgs, receipt *operations.Operation) *operations.Operation {
	if r.read == nil || !receipt.Done || receipt.Error != nil || args["kind"] != "user" {
		return receipt
	}
	if _, err := authzguard.RequirePublicPrincipalACR(ctx, "1"); err != nil {
		return receipt
	}
	var t operationResultTarget
	var responseType string
	const locate = `SELECT a.target_type,a.target_id,a.target_generation::text,
 coalesce(a.account_id,''),coalesce(a.project_id,''),o.response_type` + liveResultSQL + `
 AND o.done AND o.error_code IS NULL AND o.response_type IS NOT NULL`
	err := r.pool.QueryRow(ctx, locate, args).Scan(&t.object.Type, &t.object.ID, &t.generation, &t.account, &t.project, &responseType)
	if err != nil {
		return receipt
	}
	live, err := r.read(context.WithValue(ctx, operationPrimaryRead{}, true), t.object)
	if err != nil || live == nil || !live.ProtoReflect().IsValid() {
		return receipt
	}

	// Obtain only the expected typed result, and only after the actual Get.
	// A replacement or a lost session during the permission check fails closed.
	args["generation"] = t.generation
	args["target_type"] = t.object.Type
	args["target_id"] = t.object.ID
	args["response_type"] = "type.googleapis.com/" + string(live.ProtoReflect().Descriptor().FullName())
	if r.readFederation != nil && t.object.Type == "iam.account" && responseType == federationProviderResponseType {
		args["response_type"] = responseType
	}
	var m, result anypb.Any
	if err := r.pool.QueryRow(ctx, `SELECT o.metadata_type,o.metadata_data,o.response_type,o.response_data`+readOperationResultSQL, args).
		Scan(&m.TypeUrl, &m.Value, &result.TypeUrl, &result.Value); err != nil {
		return receipt
	}
	if r.readFederation != nil && t.object.Type == "iam.account" && t.object.ID == t.account {
		if out, handled := r.federationResult(ctx, args, t.account, &m, &result, receipt); handled {
			return out
		}
	}
	out, ok := shared.ConfirmedOperationResult(t.object, t.account, t.project, &m, &result, live)
	if !ok {
		return receipt
	}
	out.ID = receipt.ID
	return out
}

const readOperationResultSQL = liveResultSQL + `
 AND o.done AND o.error_code IS NULL AND o.response_type=@response_type
 AND a.target_type=@target_type AND a.target_id=@target_id AND a.target_generation=@generation::uuid`
