// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import (
	"context"
	"regexp"
	"strings"
	"time"
)

var (
	registrationScopeID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	registrationAppID    = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	registrationEnvID    = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	registrationSecretID = regexp.MustCompile(`^ise-[0-9a-hjkmnp-tv-z]{17}$`)
	registrationConfigID = regexp.MustCompile(`^icf-[0-9a-hjkmnp-tv-z]{17}$`)
)

// RegistrationTarget identifies one supported object in the model dictionary.
type RegistrationTarget struct {
	Type string
	ID   string
}

func ParseRegistrationTarget(raw string) (RegistrationTarget, bool) {
	if len(raw) > len("iori_application:")+128 {
		return RegistrationTarget{}, false
	}
	modelType, id, _ := strings.Cut(raw, ":")
	return NewRegistrationTarget(modelType, id)
}

func NewRegistrationTarget(modelType, id string) (RegistrationTarget, bool) {
	var pattern *regexp.Regexp
	switch modelType {
	case "account", "project":
		pattern = registrationScopeID
	case "iori_application":
		pattern = registrationAppID
	case "iori_environment":
		pattern = registrationEnvID
	case "iori_secret":
		pattern = registrationSecretID
	case "iori_config":
		pattern = registrationConfigID
	}
	if pattern == nil || len(id) > 128 || !pattern.MatchString(id) {
		return RegistrationTarget{}, false
	}
	return RegistrationTarget{Type: modelType, ID: id}, true
}

func (o RegistrationTarget) String() string { return o.Type + ":" + o.ID }

func (o RegistrationTarget) AncestorTypes() []string {
	switch o.Type {
	case "project":
		return []string{"account"}
	case "iori_application":
		return []string{"project", "account"}
	case "iori_environment":
		return []string{"iori_application", "project", "account"}
	case "iori_secret", "iori_config":
		return []string{"iori_environment", "iori_application", "project", "account"}
	default:
		return nil
	}
}

type RegistrationModelPin struct {
	Revision int64
	Digest   string
}

// RegistrationRead carries the authorized account/project and the caller's
// comparison preconditions. A native Project has no requested source version.
type RegistrationRead struct {
	Target        RegistrationTarget
	AccountID     string
	ProjectID     string
	Ancestors     []RegistrationTarget
	SourceVersion time.Time
	Model         RegistrationModelPin
}

type RegistrationOutcome uint8

const (
	RegistrationUnavailable RegistrationOutcome = iota
	RegistrationConfirmed
	RegistrationNeverRegistered
	RegistrationMissingOrMismatch
	RegistrationPermissionDenied
)

type RegistrationReadResult struct {
	Outcome  RegistrationOutcome
	Snapshot *RegistrationSnapshot
}

type RegistrationSnapshot struct {
	Target          RegistrationTarget
	AccountID       string
	ProjectID       string
	Ancestors       []RegistrationTarget
	SourceVersion   time.Time
	Model           RegistrationModelPin
	ObservedAt      time.Time
	Active          bool
	HistoryComplete bool
}

// RegistrationSnapshotReader resolves the comparison in one read-only primary
// snapshot. A result without proof carries no object coordinates.
type RegistrationSnapshotReader interface {
	ReadRegistrationSnapshot(ctx context.Context, request RegistrationRead) (RegistrationReadResult, error)
}
