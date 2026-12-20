// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

// OperationScope is issued by the server, independently of resource permissions.
// A missing scope is deliberately distinct from an explicit global login.
type OperationScope struct {
	Global    bool
	AccountID AccountID
}

func (s OperationScope) Valid() bool {
	return s.Global != (s.AccountID != "")
}

// Allows only checks the login boundary. A positive result is never a grant.
// Global objects are represented by an empty account after classification.
func (s OperationScope) Allows(account AccountID) bool {
	return s.Valid() && (s.Global || s.AccountID == account)
}
