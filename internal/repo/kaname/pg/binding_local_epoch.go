// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	bindingLocalEpochLock = "kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)"
	bindingLocalPrepare   = "kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer)"
)

// Discover the optional entry after signed RC admission. Schema migrations
// drain those writers before changing the entry, so an in-flight RR snapshot
// can safely use its previous apply path after a downgrade.
func (s *bindingSequenceCapture) useLocalEpochGuard(ctx context.Context, tx pgx.Tx, accounts []string) (bool, error) {
	if s == nil || accounts == nil || !s.registrationDeltaAccount || !s.registrationDeltaReady {
		return false, nil
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, 2, 1); err != nil {
		return false, err
	}
	const lockBody = "14b6802decb6e3b67a7ae12330abade4262d6f348448fb01b2795fe577e17065"
	const prepareBody = "12146a6b9f1fe9d51b3b1aba297b73305409bf4a484756614468312c99452a0b"
	var present, valid int
	err := tx.QueryRow(ctx, `SELECT count(p.oid),count(*) FILTER (
        WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
          AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=wanted.body_sha)
      FROM (VALUES ($1::text,$2::text),($3::text,$4::text)) wanted(signature,body_sha)
      LEFT JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(wanted.signature)
      LEFT JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace`,
		bindingLocalEpochLock, lockBody, bindingLocalPrepare, prepareBody).Scan(&present, &valid)
	if err != nil || present == 0 {
		return false, err
	}
	if valid != 2 {
		return false, kaname.ErrSourceUnconfirmed
	}
	return true, nil
}

func (s *bindingSequenceCapture) lockLocalBindingEpoch(ctx context.Context, tx pgx.Tx, accounts []string, epochs []byte) (time.Time, error) {
	var at time.Time
	var rows, reads int
	budget := s.parents.source.budget
	err := tx.QueryRow(ctx, `SELECT decision_at,logical_rows,logical_reads
      FROM kaname.authority_binding_local_epoch_lock_v1($1::text[],$2::jsonb,$3,$4)`,
		accounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &rows, &reads)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.Message == "binding stage changed" {
		return time.Time{}, errors.Join(&bindingSnapshotConflict{accounts: accounts}, err)
	}
	if err != nil {
		return time.Time{}, err
	}
	return at, chargeNativePolicyBudget(budget, rows, reads)
}

func (s *bindingSequenceCapture) prepareLocalBindingEpoch(ctx context.Context, tx pgx.Tx, id domain.AccessBindingID, accounts []string, epochs []byte) error {
	if s.binding != id || s.parents.source.conn != tx.Conn() {
		return kaname.ErrSourceUnconfirmed
	}
	var rows, reads int
	budget := s.parents.source.budget
	err := tx.QueryRow(ctx, `SELECT logical_rows,logical_reads
      FROM kaname.authority_binding_local_sequence_prepare_v1($1,$2::text[],$3::jsonb,$4,$5)`,
		string(id), accounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	if err != nil {
		return err
	}
	return chargeNativePolicyBudget(budget, rows, reads)
}
