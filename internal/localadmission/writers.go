// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package localadmission limits pressure on a process's pool. PostgreSQL
// remains the authority for ordering and quotas across processes.
package localadmission

import (
	"context"
	"crypto/sha256"
	"sync"
)

// Writers serializes local contenders for one digest before checkout. Its
// zero value is ready to use. Call the returned release exactly once.
type Writers struct {
	mu   sync.Mutex
	keys map[[sha256.Size]byte]*writer
}

type writer struct {
	slot chan struct{}
	refs int
}

func (w *Writers) Acquire(ctx context.Context, key [sha256.Size]byte) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	if w.keys == nil {
		w.keys = make(map[[sha256.Size]byte]*writer)
	}
	entry := w.keys[key]
	if entry == nil {
		entry = &writer{slot: make(chan struct{}, 1)}
		w.keys[key] = entry
	}
	entry.refs++
	w.mu.Unlock()

	drop := func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		entry.refs--
		if entry.refs == 0 {
			delete(w.keys, key)
		}
	}
	select {
	case entry.slot <- struct{}{}:
		return func() {
			<-entry.slot
			drop()
		}, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}
