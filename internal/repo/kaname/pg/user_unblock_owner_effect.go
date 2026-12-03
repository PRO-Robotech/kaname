// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto/toproto"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"google.golang.org/protobuf/types/known/anypb"
)

// This closed owner command shares the same transaction as held sources and
// policy finalization. No RPC can acquire it through a runtime writer.
type userUnblockOwnerEffect struct {
	held *userUnblockHeldSources
}

func (s *userUnblockHeldSources) reserveOwnerEffect(ctx context.Context) (*userUnblockOwnerEffect, error) {
	if s == nil || s.tx == nil || s.scope.Request == "" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	actor := domain.Subject{Type: s.scope.ActorType, ID: s.scope.Actor}
	if err := requireUserUnblockCaller(ctx, actor); err != nil {
		return nil, err
	}
	if err := chargeNativePolicyBudget(s.budget, 4+2*len(s.scope.Memberships), 18); err != nil {
		return nil, err
	}
	_, err := s.tx.Exec(ctx, `SELECT kaname._authority_user_unblock_effect_reserve_v1($1::uuid,$2,$3)`,
		s.nonce, s.scope.Request, newAuditEventID())
	if err != nil {
		return nil, err
	}
	return &userUnblockOwnerEffect{held: s}, nil
}

func (e *userUnblockOwnerEffect) execute(ctx context.Context, w *plannedSemanticWriteTx, plan *policyPlan, work *granteffect.ProofBudget) (*anypb.Any, error) {
	if e == nil || e.held == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	s := e.held
	if err := s.evaluate(ctx, w, plan, work); err != nil {
		return nil, err
	}
	response, err := s.operationResponse(ctx, w)
	if err != nil {
		return nil, err
	}
	var committed []byte
	if err = s.tx.QueryRow(ctx, `SELECT kaname._authority_user_unblock_effect_v1($1::uuid,$2,$3,$4)`,
		s.nonce, s.scope.Request, w.fence.decisionAt, response.Value).Scan(&committed); err != nil {
		return nil, err
	}
	if !bytes.Equal(committed, response.Value) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return response, ctx.Err()
}

func (s *userUnblockHeldSources) operationResponse(ctx context.Context, w *plannedSemanticWriteTx) (*anypb.Any, error) {
	before, err := w.Users().Get(ctx, s.scope.Target)
	if err != nil {
		return nil, err
	}
	if before.ID != s.scope.Target || before.AccountID != s.scope.Home || before.InviteStatus != s.scope.Status {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	before.InviteStatus = domain.InviteStatusActive
	return toproto.MarshalUserOperationResponse(before)
}
