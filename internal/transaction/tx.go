// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package transaction

import "context"

// Tx is an opaque transaction handle shared by writers and result recorders.
// Only the transaction owner may commit or roll it back.
type Tx interface {
	Commit(context.Context) error
	Rollback(context.Context) error
}
