// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// limitSelectorVerbsLockWait bounds selector and pending lock waits under
// installation admission and preserves a tighter connection budget.
func limitSelectorVerbsLockWait(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT set_config('lock_timeout',
	    (SELECT least(coalesce(nullif(setting::int, 0), 250), 250)::text
	     FROM pg_settings WHERE name = 'lock_timeout'), true)`)
	return err
}

// finishSelectorVerbsClaim is the last lock in a queue-driven role mutation.
// An old writer may enqueue while it is still applying the corresponding
// selector changes. NOWAIT lets that transaction proceed if it owns the work
// row and needs any selector or pending lock held by this transaction.
// Superseded attempts roll back the projection and pending removal together.
func finishSelectorVerbsClaim(ctx context.Context, tx pgx.Tx, id domain.RoleID, claim kaname.SelectorVerbsClaim) error {
	if claim.RoleID != id || claim.Generation == "" || claim.Token == "" {
		return kaname.ErrSelectorVerbsClaimLost
	}
	tag, err := tx.Exec(ctx, `DELETE FROM kaname.role_selector_verbs_pending WHERE role_id = $1`, string(id))
	if err != nil {
		return fmt.Errorf("dequeue selector verbs: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return kaname.ErrSelectorVerbsClaimLost
	}
	tag, err = tx.Exec(ctx, `SELECT 1 FROM kaname.role_selector_verbs_work
	    WHERE role_id = $1 AND requested = $2::uuid AND lease_token = $3::uuid
	    FOR UPDATE NOWAIT`, string(id), claim.Generation, claim.Token)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return kaname.ErrSelectorVerbsClaimLost
	}
	if err != nil {
		return fmt.Errorf("lock selector verbs claim: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return kaname.ErrSelectorVerbsClaimLost
	}
	tag, err = tx.Exec(ctx, `WITH completed AS (
	    UPDATE kaname.role_selector_verbs_work
	    SET completed = requested, lease_token = NULL, available_at = clock_timestamp()
	    WHERE role_id = $1 AND available_at > clock_timestamp()
	    RETURNING role_id, completed
	)
	INSERT INTO kaname.role_selector_verbs_completion (role_id, generation, token)
	SELECT role_id, completed, $2::uuid FROM completed`, string(id), claim.Token)
	if err != nil {
		return fmt.Errorf("complete selector verbs claim: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return kaname.ErrSelectorVerbsClaimLost
	}
	return nil
}
