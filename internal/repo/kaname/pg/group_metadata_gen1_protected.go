// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

func (e *EnrolledGroupMetadataWriter) applyProtected(ctx context.Context, tx pgx.Tx, stage *metadataStage, actor domain.Subject, patch, population json.RawMessage, beforeWrite func(*authorityWriteTx, time.Time) (*domain.Group, error)) (domain.Group, error) {
	if stage.grant == nil {
		return domain.Group{}, kaname.ErrSourceUnconfirmed
	}
	policy := e.seat.policy
	budget := stage.plan.nativeBudget
	work := metadataProtectedWorkLimit
	identity := policy.bundle.Identity()
	var receipt struct {
		protectedMetadataCost
		Entered time.Time `json:"entered_at"`
	}
	err := tx.QueryRow(ctx, `SELECT kaname.authority_group_gen1_protected_prepare_v1(
		jsonb_build_object('type',$1::text,'id',$2::text),$3,
		jsonb_build_array($4::text,$5::text,$6::jsonb),$7::jsonb,$8,$9,$10,
		$11::jsonb,$12::jsonb,$13,$14,$15,$16,$17)`,
		string(actor.Type), string(actor.ID), stage.request.id, stage.xmin, stage.ctid, stage.old, patch,
		identity.ModelID, identity.CatalogID, identity.ProjectorVersion, population, stage.plan.epochs,
		e.seat.runtimeOID, e.seat.runtimeName, budget.RemainingRows(), budget.RemainingReads(), work).Scan(&receipt)
	if err != nil {
		return domain.Group{}, groupProtectedMetadataErr(err)
	}
	if receipt.Entered.IsZero() {
		return domain.Group{}, kaname.ErrSourceUnconfirmed
	}
	if err := stage.chargeProtected(receipt.protectedMetadataCost, &work); err != nil {
		return domain.Group{}, err
	}
	w := &authorityWriteTx{population: stage.plan.population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: receipt.Entered.UTC()}, producerBudget: stage.plan.nativeBudget}
	if err := policy.protectPolicyPlanAt(ctx, w, stage.plan, policyPlanBeforeMetadataFreeze); err != nil {
		return domain.Group{}, err
	}
	if err := stage.freezeProtected(ctx, tx, policy.bundle, actor, patch, &work); err != nil {
		return domain.Group{}, groupGen1ExecutionError(err)
	}
	metadata := MetadataMutationWriters{policy: policy}
	semantic, err := metadata.finalizeMetadataAuthorization(ctx, w, stage, policyPlanBeforeMetadataWrite)
	if err != nil {
		return domain.Group{}, err
	}
	if err := stage.approveProtectedApply(ctx, semantic, &work); err != nil {
		return domain.Group{}, groupGen1ExecutionError(err)
	}
	if applied, err := beforeWrite(w, semantic.fence.decisionAt); err != nil {
		return domain.Group{}, err
	} else if applied != nil {
		return *applied, nil
	}
	row := tx.QueryRow(ctx, `SELECT `+groupCols+` FROM jsonb_populate_record(NULL::kaname.groups,
		kaname.authority_group_gen1_protected_write_v1($1,$2))`, stage.request.id, semantic.fence.decisionAt)
	updated, err := scanGroup(row)
	if err != nil {
		return domain.Group{}, groupGen1ExecutionError(mapErr(err, "Group.Update", stage.request.name))
	}
	return updated, nil
}
