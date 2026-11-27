// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"time"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

type userUnblockGen1HeldScope struct {
	Scope  userUnblockPhysicalScope
	Cutoff time.Time
}

func (p *userUnblockGen1Preparation) holdScope(ctx context.Context, tx pgx.Tx, plan *policyPlan, held *userUnblockGen1HeldScope) error {
	if err := chargeNativePolicyBudget(plan.nativeBudget, 0, 2); err != nil {
		return err
	}
	var trusted bool
	if err := tx.QueryRow(ctx, userUnblockGen1HoldCatalogSQL, p.runtimeOID, nil, true).Scan(&trusted); err != nil {
		return err
	}
	if !trusted {
		return kaname.ErrSemanticIdentityUnavailable
	}
	var raw json.RawMessage
	if err := tx.QueryRow(ctx, `SELECT kaname.authority_user_unblock_gen1_hold_v1()`).Scan(&raw); err != nil {
		return err
	}
	if json.Unmarshal(raw, held) != nil || held.Cutoff.IsZero() {
		return kaname.ErrSourceUnconfirmed
	}
	return chargeNativePolicyBudget(plan.nativeBudget, held.Scope.rowCount(), 0)
}

const userUnblockGen1HoldCatalogSQL = `
WITH expected(signature,digest,result,args,definer,volatility,exported,language) AS (VALUES
 ('kaname._authority_user_unblock_enrollment_storage_v1()',
  'fe3348728096ccdc584e6120b17af9663d1643620c7910ca0a0ae4dcb7247357','boolean',
  NULL::text[],false,'s',false,'sql'),
 ('kaname._authority_user_unblock_gen1_held_frame_v1()',
  '7268a29628b5158c28f85e727ade413dca59426221b4f86ca3b4724047067d1a','jsonb',
  NULL::text[],false,'v',false,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_hold_v1()',
  '30c9b95425349630e1072d136b5f4051301e6d9fd557cd928e5a3368de896284','jsonb',
  NULL::text[],true,'v',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_sources_install_v1(regrole,regrole,text,text,text)',
  '3e56a9dfcd4a5aad45f4af79bef97dbe081862ce17620ad81e2f1c7962294a04','void',
  ARRAY['p_runtime','p_seat','p_model','p_catalog','p_projector'],false,'v',false,'plpgsql')
` + userUnblockGen1CatalogChecks
