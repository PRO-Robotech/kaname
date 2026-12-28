// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package initialization

import (
	"regexp"
	"strings"
)

// The launcher requests a new Pod so kubelet runs db-check again with the
// runtime login. The migration container only has the check's local evidence.
const (
	RuntimeCheckStaleExitCode = 75
	RuntimeCheckStaleMessage  = "PostgreSQL primary changed after db-check"
	runtimeCheckStalePrefix   = RuntimeCheckStaleMessage + ": "
	WriterBindingEnv          = "KANAME_OPERATION_WRITER_BINDING"
	CreationIDEnv             = "KANAME_OPERATION_CREATION_ID"
	RestoreReviewExitCode     = 76
	RestoreReviewMessage      = "PostgreSQL restore requires reconciliation by the database owner"
)

var runtimeCheckRefreshIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type RuntimeCheckStale struct {
	ID string
}

func (*RuntimeCheckStale) Error() string {
	return RuntimeCheckStaleMessage
}

func (e *RuntimeCheckStale) TerminationMessage() string {
	return runtimeCheckStalePrefix + e.ID
}

func ValidRuntimeCheckRefreshID(id string) bool {
	return runtimeCheckRefreshIDPattern.MatchString(id)
}

func RuntimeCheckRefreshID(message string) string {
	id, ok := strings.CutPrefix(message, runtimeCheckStalePrefix)
	if ok && ValidRuntimeCheckRefreshID(id) {
		return id
	}
	return ""
}
