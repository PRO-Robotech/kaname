// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	bindingLocalEpochLock    = "kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)"
	bindingLocalEpochRebase  = "kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer)"
	bindingLocalVerification = "kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)"
	bindingLocalPrepare      = "kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer)"
)

type localEpochMode uint8

const (
	legacyEpochs localEpochMode = iota
	localEpochs
	localEpochsWithRebase
	localEpochsWithVerification
)

// Discover the optional entry after signed RC admission. Schema migrations
// drain those writers before changing the entry, so an in-flight RR snapshot
// can safely use its previous apply path after a downgrade.
func (s *bindingSequenceCapture) localEpochGuard(ctx context.Context, tx pgx.Tx, accounts []string) (localEpochMode, error) {
	if s == nil || accounts == nil || !s.registrationDeltaAccount || !s.registrationDeltaReady {
		return legacyEpochs, nil
	}
	rows := 3
	if s.verificationDeltaReady {
		rows++
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, rows, 1); err != nil {
		return legacyEpochs, err
	}
	const rebaseBody = "29e59de3690e89153d0126dade9bbb712327a0ca3f5f836d3e3fb559c14dd9e8"
	const lockBody = "14b6802decb6e3b67a7ae12330abade4262d6f348448fb01b2795fe577e17065"
	const prepareBody = "12146a6b9f1fe9d51b3b1aba297b73305409bf4a484756614468312c99452a0b"
	const verificationBody = "06368c721eb18ed995372fd3ae33c34b3a08267118d6b32ba158c8dcad77edfe"
	var present, valid int
	var rebase bool
	err := tx.QueryRow(ctx, `SELECT count(p.oid),bool_or(wanted.signature=$5 AND p.oid IS NOT NULL),count(*) FILTER (
        WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
          AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=wanted.body_sha)
      FROM (VALUES ($1::text,$2::text),($3::text,$4::text),($5::text,$6::text),
          (CASE WHEN $9::boolean THEN $7::text END,$8::text)) wanted(signature,body_sha)
      LEFT JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(wanted.signature)
      LEFT JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace`,
		bindingLocalEpochLock, lockBody, bindingLocalPrepare, prepareBody, bindingLocalEpochRebase, rebaseBody,
		bindingLocalVerification, verificationBody, s.verificationDeltaReady).Scan(&present, &rebase, &valid)
	if err != nil {
		return legacyEpochs, err
	}
	if s.verificationDeltaReady {
		if valid != 4 {
			return legacyEpochs, kaname.ErrSourceUnconfirmed
		}
		return localEpochsWithVerification, nil
	}
	if present == 0 {
		return legacyEpochs, nil
	}
	if valid == 3 {
		return localEpochsWithRebase, nil
	}
	if rebase || valid != 2 {
		return legacyEpochs, kaname.ErrSourceUnconfirmed
	}
	return localEpochs, nil
}

func (s *bindingSequenceCapture) lockLocalBindingEpoch(ctx context.Context, tx pgx.Tx, accounts []string, epochs []byte) (time.Time, error) {
	at, _, err := s.acquireLocalBindingEpoch(ctx, tx, accounts, epochs, localEpochs)
	return at, err
}

func (s *bindingSequenceCapture) acquireLocalBindingEpoch(ctx context.Context, tx pgx.Tx, accounts []string, epochs []byte, mode localEpochMode) (time.Time, []byte, error) {
	var at time.Time
	var rows, reads int
	budget := s.parents.source.budget
	var err error
	switch mode {
	case localEpochsWithVerification:
		claim, ok := seed.BindingClaimFromContext(ctx)
		if !ok || claim.ID != s.binding || claim.Generation <= 0 || claim.Token == "" {
			return time.Time{}, nil, seed.ErrBindingClaimLost
		}
		err = tx.QueryRow(ctx, `SELECT decision_at,logical_rows,logical_reads,held_epochs
      FROM kaname.authority_binding_local_epoch_lock_v3($1::text[],$2::jsonb,$3,$4::uuid,$5,$6)`,
			accounts, epochs, claim.Generation, claim.Token, budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &rows, &reads, &epochs)
	case localEpochsWithRebase:
		err = tx.QueryRow(ctx, `SELECT decision_at,logical_rows,logical_reads,held_epochs
      FROM kaname.authority_binding_local_epoch_lock_v2($1::text[],$2::jsonb,$3,$4)`,
			accounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &rows, &reads, &epochs)
	default:
		err = tx.QueryRow(ctx, `SELECT decision_at,logical_rows,logical_reads
      FROM kaname.authority_binding_local_epoch_lock_v1($1::text[],$2::jsonb,$3,$4)`,
			accounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &rows, &reads)
	}
	if verificationLeaseLost(err) {
		return time.Time{}, nil, errors.Join(seed.ErrBindingClaimLost, err)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.Message == "binding stage changed" {
		return time.Time{}, nil, errors.Join(&bindingSnapshotConflict{accounts: accounts}, err)
	}
	if err != nil {
		return time.Time{}, nil, err
	}
	return at, epochs, chargeNativePolicyBudget(budget, rows, reads)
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
