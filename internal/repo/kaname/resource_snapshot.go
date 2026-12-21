// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import "github.com/PRO-Robotech/kaname/internal/clients"

// ResourceSnapshot judges permissions using exactly the state used to read
// the resource page, including its cursor and any secondary lookups.
type ResourceSnapshot interface {
	Reader
	clients.RelationStore
	clients.RelationQueries
}
