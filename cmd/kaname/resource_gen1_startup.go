// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *services) wireGen1ResourceRegistration(ctx context.Context, repo *kanamepg.Repository, bundle *granteffect.Bundle, participant *kanamepg.ResourceObjectParticipant, pool *pgxpool.Pool, seats ...*pgxpool.Pool) error {
	if s.internalIAMHandler == nil || s.resourceRegistrar == nil || s.resourceGate == nil {
		return fmt.Errorf("Gen1 resource registration composition is incomplete")
	}
	if len(seats) > 1 {
		return fmt.Errorf("Gen1 resource registration has multiple Grant executors")
	}
	runner, err := kanamepg.NewResourceDecisionRunner(ctx, repo, bundle, s.resourceGate)
	if err != nil {
		return fmt.Errorf("Gen1 signed resource decisions: %w", err)
	}
	if len(seats) == 1 && seats[0] != nil {
		runner, err = runner.WithGen1PublicationExecutor(ctx, kanamepg.New(seats[0], nil))
		if err != nil {
			return fmt.Errorf("Gen1 signed publication writer: %w", err)
		}
	}
	beginner, err := participant.RegistrationTxBeginner(pool)
	if err != nil {
		return err
	}
	if err := s.resourceRegistrar.WithResourceDecisionRunner(runner); err != nil {
		return err
	}
	s.resourceRegistrar.WithResourceTxBeginner(beginner)
	s.gen1ResourceDecisions = runner
	return nil
}

func (s *services) wireGen1RoleOrBindingGenerationWorker(engine *reconcile.Reconciler) error {
	if s == nil || s.gen1ResourceDecisions == nil {
		return fmt.Errorf("Gen1 signed Role or AccessBinding generation worker is absent")
	}
	return engine.WithBackgroundRoleOrBindingGenerationReconciler(s.gen1ResourceDecisions)
}
