// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// commandAuthorityWindow belongs to a single guarded writer and pre-image.
// A nil deadline is meaningful only after an affirmative source has been
// observed. It must not be inferred from a missing witness.
type commandAuthorityWindow struct {
	writer    *authorityWriteTx
	actor     domain.Subject
	at        time.Time
	until     *time.Time
	witnesses int
	sealed    bool
}

func (w *authorityWriteTx) startAuthorityWindow(actor domain.Subject) {
	w.commandWindow = &commandAuthorityWindow{writer: w, actor: actor, at: w.fence.decisionAt}
}

func (p *commandAuthorityWindow) observe(t time.Time) {
	if t.IsZero() {
		p.confirm(nil)
		return
	}
	p.confirm(&t)
}

func (p *commandAuthorityWindow) confirm(expiry *time.Time) {
	if p == nil || p.sealed {
		return
	}
	p.witnesses++
	if expiry != nil && (p.until == nil || expiry.Before(*p.until)) {
		copyOfExpiry := *expiry
		p.until = &copyOfExpiry
	}
}

// ObserveGrantSources records the conservative bound for an entire semantic
// proof. A binding may contribute only part of the resulting permission.
func (w *semanticAuthorityWriteTx) ObserveGrantSources(actor domain.Subject, at time.Time, until *time.Time) error {
	p := w.commandWindow
	if p == nil {
		return nil
	}
	if p.sealed || p.writer != w.authorityWriteTx || p.actor != actor || !p.at.Equal(at) {
		return kaname.ErrSourceUnconfirmed
	}
	p.confirm(until)
	return nil
}

func (p *commandAuthorityWindow) seal(w *authorityWriteTx, actor domain.Subject) error {
	if p == nil || p.sealed || w == nil || p.writer != w || w.commandWindow != p || p.actor != actor || p.at.IsZero() ||
		!p.at.Equal(w.fence.decisionAt) || p.witnesses == 0 || p.until != nil && !p.until.After(p.at) {
		return kaname.ErrSourceUnconfirmed
	}
	p.sealed = true
	return nil
}

// checkBeforeCommit uses the same primary and the same decision as the
// held writer. A retry must reacquire all sources before any new effects.
func (p *commandAuthorityWindow) checkBeforeCommit(ctx context.Context, w *authorityWriteTx) error {
	if p == nil || !p.sealed || w == nil || w.closed || w != p.writer || w.commandWindow != p ||
		!p.at.Equal(w.fence.decisionAt) || p.witnesses == 0 {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(w.producerBudget, 1, 1); err != nil {
		return err
	}
	var now time.Time
	if err := w.tx.QueryRow(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if now.Before(p.at) || p.until != nil && !now.Before(*p.until) {
		return iamerr.ErrAborted
	}
	return nil
}
