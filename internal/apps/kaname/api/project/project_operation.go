// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationchange"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func admitProjectChange(ctx context.Context, repo operations.Repo, op operations.Operation) (operations.Repo, kaname.ProjectChange, error) {
	worker, change, err := operationchange.AdmitResourceChange(ctx, repo, op)
	if err != nil {
		return nil, nil, err
	}
	return worker, func(work context.Context, w Writer, pid domain.ProjectID, aid domain.AccountID) (kaname.FinishProjectChange, error) {
		return change(work, w, domain.ResourceRef{Type: "iam.project", ID: string(pid)}, aid)
	}, nil
}
