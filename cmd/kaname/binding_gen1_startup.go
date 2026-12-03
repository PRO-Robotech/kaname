// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"

	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func (s *services) wireGen1BindingLifecycle(stages *kanamepg.BindingStageParticipant) error {
	if s == nil || s.accessBindingHandler == nil {
		return errors.New("Gen1 binding lifecycle handler is absent")
	}
	if err := s.bindingReconciler.WithStagedBindingReconciler(stages); err != nil {
		return fmt.Errorf("Gen1 binding lifecycle: %w", err)
	}
	// Delete and Revoke use the same signed participant as reconciliation.
	// Its Delete sequence can witness removal of a pending label generation.
	s.accessBindingHandler.WithBindingWithdrawal(stages)
	return nil
}
