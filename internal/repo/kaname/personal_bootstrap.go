// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// PersonalBootstrapIntent describes only the predetermined objects of the
// HumanAdmission mirror. Existing invitations keep PreviousAccount as home.
type PersonalBootstrapIntent struct {
	Fresh            bool
	UserID           domain.UserID
	Email            domain.Email
	ExternalID       domain.ExternalSubject
	PreviousAccount  domain.AccountID
	AccountID        domain.AccountID
	ProjectID        domain.ProjectID
	OwnerBindingID   domain.AccessBindingID
	ProjectBindingID domain.AccessBindingID
	Names            [2]domain.AccountName
	Actor            string
}

// PersonalBootstrapWriter is present only on an enrolled registration writer.
// Approval precedes both the user transition and the first resource insertion.
type PersonalBootstrapWriter interface {
	PreparePersonalBootstrap(context.Context, PersonalBootstrapIntent) error
}
