// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import "context"

const MaxRegistrationPage = 200

// RegistrationListQuery derives Service and Module from the authenticated peer.
// AfterAccount, when present, binds continuation to the current Project owner.
type RegistrationListQuery struct {
	Service, Module, ProjectID string
	Limit                      int
	AfterAccount               string
	After                      RegistrationTarget
}

type RegistrationPage struct {
	AccountID string
	Items     []RegistrationTarget
	More      bool
}

type ModuleRegistrationReader interface {
	ListModuleRegistrations(context.Context, RegistrationListQuery) (RegistrationPage, error)
}
