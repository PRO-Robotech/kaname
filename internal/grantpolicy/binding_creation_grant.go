// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type BindingCreationGrantMode uint8

const (
	FullDirectBindingCreation BindingCreationGrantMode = iota + 1
	FullDelegatedBindingCreation
	Gen1ProtectedBindingCreation
)

type BindingCreationGrantPhase uint8

const (
	BindingCreationAdmission BindingCreationGrantPhase = iota + 1
	BindingCreationWrite
)

type bindingCreationCheck func(context.Context, kaname.SemanticAuthorityWriter, domain.Subject, domain.AccessBinding, domain.Role) error

// BindingCreationGrantGate carries the executable check and the variant it serves.
type BindingCreationGrantGate struct {
	mode  BindingCreationGrantMode
	phase BindingCreationGrantPhase
	check bindingCreationCheck
}

func (g BindingCreationGrantGate) Covers(mode BindingCreationGrantMode, phase BindingCreationGrantPhase) bool {
	return g.check != nil && g.mode == mode && g.phase == phase
}

func (g BindingCreationGrantGate) Require(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, held domain.AccessBinding, role domain.Role) error {
	if g.check == nil {
		return unavailable()
	}
	return g.check(ctx, w, actor, held, role)
}

type BindingCreationGrantChecks struct {
	Admission BindingCreationGrantGate
	Write     BindingCreationGrantGate
}

// FullBindingCreationGrantPlan is used by both FULL authorization-only and worker callbacks.
type FullBindingCreationGrantPlan struct {
	Direct    BindingCreationGrantChecks
	Delegated BindingCreationGrantChecks
}

func NewFullBindingCreationGrantPlan(delegated func(context.Context, kaname.SemanticAuthorityWriter, domain.Subject, domain.AccessBinding, domain.Role) error) FullBindingCreationGrantPlan {
	return FullBindingCreationGrantPlan{
		Direct:    bindingCreationGrantChecks(FullDirectBindingCreation, requireDirectBindingCreation),
		Delegated: bindingCreationGrantChecks(FullDelegatedBindingCreation, delegated),
	}
}

// NewProtectedBindingCreationGrant supplies the checks for the signed Gen1 command.
func NewProtectedBindingCreationGrant() BindingCreationGrantChecks {
	return bindingCreationGrantChecks(Gen1ProtectedBindingCreation, requireDirectBindingCreation)
}

func bindingCreationGrantChecks(mode BindingCreationGrantMode, check bindingCreationCheck) BindingCreationGrantChecks {
	return BindingCreationGrantChecks{
		Admission: BindingCreationGrantGate{mode: mode, phase: BindingCreationAdmission, check: check},
		Write:     BindingCreationGrantGate{mode: mode, phase: BindingCreationWrite, check: check},
	}
}

func requireDirectBindingCreation(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, held domain.AccessBinding, role domain.Role) error {
	return RequireBinding(ctx, w, actor, granteffect.Binding{
		SourceID: string(held.ID), Role: role, Scope: domain.ScopeAnchor{Type: string(held.ResourceType), ID: held.ResourceID},
		Target: held.Target, Subjects: held.Subjects, CapabilityVersion: 1,
	})
}
