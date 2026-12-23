// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "time"

// AccountAccessChange identifies exactly one attempt to change the access
// state. Only the operator's authenticated identity scopes its retry key.
// The caller cannot supply an actor, a session or a decision timestamp.
type AccountAccessChange struct {
	Account          AccountID
	Reason           AccountAccessReason
	Key              string
	ExpectedRevision int64
}

type AccountAccessReason string

const (
	SuspendForAbuse  AccountAccessReason = "ABUSE"
	ResumeAfterAbuse AccountAccessReason = "ABUSE_RESOLVED"
)

func (c AccountAccessChange) Valid() bool {
	if !IsAccountID(string(c.Account)) || len(c.Key) == 0 || len(c.Key) > 128 {
		return false
	}
	for i := 0; i < len(c.Key); i++ {
		b := c.Key[i]
		if !(isLowerLetter(b) || isDigit(b) || b >= 'A' && b <= 'Z' || b == '-' || b == '_') {
			return false
		}
	}
	return c.Reason == SuspendForAbuse && c.ExpectedRevision == 0 ||
		c.Reason == ResumeAfterAbuse && c.ExpectedRevision > 0
}

// AccountAccessStatus is the control-plane view, never an Account read.
type AccountAccessStatus struct {
	Account   AccountID
	Suspended bool
	Revision  int64
	ChangedAt time.Time
}
