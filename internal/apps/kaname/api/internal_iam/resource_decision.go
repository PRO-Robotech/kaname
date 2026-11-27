// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// Нейтральный контракт не создаёт импорт PG→API, в том числе в in-package tests.
type ResourceDecisionRunner = kaname.ResourceDecisionRunner

type initialAccessLabelRegistrar interface {
	CanRegisterInitialAccessLabels() bool
}

// CanRegisterInitialAccessLabels reports the installed runner's routing
// capability. Authorization happens in RunResourceDecision for each request.
func (uc *RegisterResourceUseCase) CanRegisterInitialAccessLabels() bool {
	if uc == nil || uc.resourceDecision == nil {
		return false
	}
	writer, ok := uc.resourceDecision.runner.(initialAccessLabelRegistrar)
	return ok && writer.CanRegisterInitialAccessLabels()
}

// A configured route with a missing runner returns Unavailable for its actions.
type resourceDecisionRoute struct{ runner ResourceDecisionRunner }

// RequireSignedResourceDecisions requires the composed runner for mutations
// exposed by the internal listener. Refusal auditing keeps its own route.
func (uc *RegisterResourceUseCase) RequireSignedResourceDecisions() *RegisterResourceUseCase {
	uc.signedResourceDecisionsRequired = true
	return uc
}

// WithResourceDecisionRunner selects signed decisions for every resource action.
func (uc *RegisterResourceUseCase) WithResourceDecisionRunner(runner ResourceDecisionRunner) error {
	if uc == nil {
		return errors.New("resource registrar is absent")
	}
	uc.resourceDecision = &resourceDecisionRoute{runner: runner}
	return uc.resourceDecision.validate()
}

// WithResourceWithdrawalDecisionRunner selects the signed Gen1 runner for
// UnregisterResource, pure publication, and unregister refusal audit.
func (uc *RegisterResourceUseCase) WithResourceWithdrawalDecisionRunner(runner ResourceDecisionRunner) error {
	if uc == nil {
		return errors.New("resource registrar is absent")
	}
	uc.resourceWithdrawalDecision = &resourceDecisionRoute{runner: runner}
	return uc.resourceWithdrawalDecision.validate()
}

func (r *resourceDecisionRoute) validate() error {
	if r.runner == nil {
		return errors.New("resource decision runner is absent")
	}
	return nil
}

func (uc *RegisterResourceUseCase) resourceDecisionFor(action kaname.ResourceDecisionAction, refusalUnregister bool) *resourceDecisionRoute {
	if uc.resourceDecision != nil {
		return uc.resourceDecision
	}
	switch action {
	case kaname.ResourceDecisionRegister:
	case kaname.ResourceDecisionUnregister, kaname.ResourceDecisionPublish, kaname.ResourceDecisionUnpublish:
		if uc.resourceWithdrawalDecision != nil {
			return uc.resourceWithdrawalDecision
		}
	case kaname.ResourceDecisionRecordRefusal:
		if refusalUnregister {
			return uc.resourceWithdrawalDecision
		}
		return nil
	default:
		return nil
	}
	if uc.signedResourceDecisionsRequired {
		return &resourceDecisionRoute{}
	}
	return nil
}

func (r *resourceDecisionRoute) run(ctx context.Context, in kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, error) {
	if r.runner == nil {
		return kaname.ResourceDecisionResult{}, iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
	}
	result, err := r.runner.RunResourceDecision(ctx, in.Snapshot())
	var field *kaname.ResourceDecisionFieldError
	if errors.As(err, &field) {
		return kaname.ResourceDecisionResult{}, shared.InvalidArg(field.Field, field.Description)
	}
	return result, err
}
