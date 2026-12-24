// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/subscriptionjournal"
)

// SubscriptionLiveProjects checks the current login, the canonical owner of
// each live project and project:v_get on one primary snapshot.
func (r *PrimaryAccountDecisions) SubscriptionLiveProjects(ctx context.Context, subject string, ids []string) ([]bool, error) {
	out := make([]bool, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	const kind = subscriptionjournal.KindProject
	targets := make([]service.ResourceRef, len(ids))
	for i, id := range ids {
		targets[i] = service.ResourceRef{Type: kind, ID: id}
	}
	err := r.WithAccountDecisions(ctx, targets, func(reader service.DecisionReader, _ time.Time, active []bool) error {
		login, err := subscriptionjournal.ResolveLogin(ctx, subject, reader)
		if err != nil {
			return err
		}
		objects := make([]string, 0, len(targets))
		positions := make([]int, 0, len(targets))
		for i, target := range targets {
			scope := reader.TargetScope(target)
			if active[i] && scope.Kind == service.TargetScopeAccount && login.Allows(scope.AccountID) {
				objects = append(objects, kind+":"+target.ID)
				positions = append(positions, i)
			}
		}
		if len(objects) == 0 {
			return nil
		}
		allowed, err := reader.BatchCheckWithContext(ctx, subject, "v_get", objects, nil)
		if err != nil {
			return err
		}
		if len(allowed) != len(positions) {
			return iamerr.ErrUnavailable
		}
		for i, position := range positions {
			out[position] = allowed[i]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
