// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// RegistrationTarget names an object in the model dictionary. Ownership and
// its scope are proven by the primary reader, not by the token's spelling.
type RegistrationTarget struct {
	Type string
	ID   string
}

func (t RegistrationTarget) String() string { return t.Type + ":" + t.ID }

type RegistrationModelPin struct {
	Revision int64
	Digest   string
}

// RegistrationRead compares client coordinates after deriving Service and
// CatalogModule from the authenticated installation roster.
type RegistrationRead struct {
	Service string
	Module  string
	// ReaderID is set only by the verified registration-reader profile.
	ReaderID  domain.ServiceAccountID
	Target    RegistrationTarget
	AccountID string
	ProjectID string
	Ancestors []RegistrationTarget
	Version   time.Time
	Model     RegistrationModelPin
}

// RegistrationSnapshot contains positive evidence of the current
// registration. It makes no assertion about the complete lifecycle history.
type RegistrationSnapshot struct {
	Target     RegistrationTarget
	AccountID  string
	ProjectID  string
	Ancestors  []RegistrationTarget
	Version    time.Time
	Model      RegistrationModelPin
	ObservedAt time.Time
}

type RegistrationSnapshotReader interface {
	// A nil snapshot and nil error is the single undisclosed negative outcome.
	ReadRegistrationSnapshot(context.Context, RegistrationRead) (*RegistrationSnapshot, error)
}
