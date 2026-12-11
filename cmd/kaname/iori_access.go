// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	internaliamapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// ioriCheckAuthorizer scopes the dedicated Iori reader before the ordinary
// CheckRelation resolver. Local denial remains a negative IAM answer.
type ioriCheckAuthorizer struct {
	gate *authzguard.IORIReadGate
	next internaliamapp.Authorizer
}

func (a ioriCheckAuthorizer) CheckRelation(ctx context.Context, req service.CheckRelationRequest) (*service.CheckResult, error) {
	matched, allowed, err := a.gate.Check(ctx, req.Subject, req.Object, req.Relation)
	if err != nil {
		return nil, iamerr.ErrUnavailable
	}
	if matched && !allowed {
		return &service.CheckResult{}, nil
	}
	return a.next.CheckRelation(ctx, req)
}
