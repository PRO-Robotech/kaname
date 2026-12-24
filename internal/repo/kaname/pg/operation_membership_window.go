// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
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

func (p *commandAuthorityWindow) belongsTo(w *authorityWriteTx) bool {
	return p != nil && p.sealed && w != nil && !w.closed && w == p.writer && w.commandWindow == p &&
		p.at.Equal(w.fence.decisionAt) && p.witnesses > 0
}

// claimCRUDBody hands the sealed interval to the one-time owner claim.
// The setting transports it only until the claim. Completion uses the
// private manifest, and an older database cannot acknowledge this protocol.
func (p *commandAuthorityWindow) claimCRUDBody(ctx context.Context, w *authorityWriteTx, intent json.RawMessage) ([]byte, error) {
	var request crudIntent
	if !p.belongsTo(w) || json.Unmarshal(intent, &request) != nil || request.Kind != "crud" || request.Actor != subjectPolicyKey(p.actor) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	switch request.Command {
	case "project.delete", "service_account.delete":
		// In both cases the input contains only the deleted object's ID.
	case "project.create":
		// assert_body has already checked every byte of the request. Bind
		// the time witness to that attempt without transporting labels or
		// the project description through the bounded local setting.
		var target struct {
			ID        domain.ProjectID
			AccountID domain.AccountID
		}
		if json.Unmarshal(request.Input, &target) != nil || target.ID == "" || target.AccountID == "" {
			return nil, kaname.ErrSourceUnconfirmed
		}
		var err error
		request.Input, err = json.Marshal(target)
		if err != nil {
			return nil, err
		}
		intent, err = json.Marshal(request)
		if err != nil {
			return nil, err
		}
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	stamp, err := json.Marshal(struct {
		Version   int             `json:"version"`
		Intent    json.RawMessage `json:"intent"`
		At        time.Time       `json:"at"`
		Until     *time.Time      `json:"until"`
		Unbounded bool            `json:"unbounded"`
	}{1, intent, p.at, p.until, p.until == nil})
	if err != nil {
		return nil, err
	}
	// Reserve the local setting, claim acknowledgement and deferred clock.
	if err = chargeNativePolicyBudget(w.producerBudget, 3, 3); err != nil {
		return nil, err
	}
	if _, err = w.tx.Exec(ctx, "SELECT pg_catalog.set_config('kaname.crud_authority_window',$1,true)", string(stamp)); err != nil {
		return nil, err
	}
	var result []byte
	var confirmed bool
	err = w.tx.QueryRow(ctx, `WITH claimed AS MATERIALIZED (
 SELECT kaname.authority_resource_crud_body_values_v3() AS value
) SELECT value, value->'command_window_v1' IS NOT DISTINCT FROM $1::jsonb FROM claimed`, stamp).Scan(&result, &confirmed)
	if err != nil {
		return nil, err
	}
	if !confirmed {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return result, nil
}

// checkBeforeCommit uses the same primary and the same decision as the
// held writer. A retry must reacquire all sources before any new effects.
func (p *commandAuthorityWindow) checkBeforeCommit(ctx context.Context, w *authorityWriteTx) error {
	if !p.belongsTo(w) {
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
