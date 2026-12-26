// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A pre-migration schema uses the existing GLOBAL entry. A present entry has
// to match the installed owner, preflight function, body, and grant.
func validateParallelRegistrationEntry(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var present, valid bool
	err := pool.QueryRow(ctx, `
		SELECT entry.oid IS NOT NULL, coalesce(
			p.proowner=n.nspowner AND n.nspname='kaname' AND p.prosecdef AND p.prokind='f'
			AND p.provolatile='v' AND p.proparallel='u' AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
			AND p.prorettype='timestamptz'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
			AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
			AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='85010d2ea3a419568d5cb11d342d70a6a5843e20532ba18849d3cbaf230f9dfa'
			AND has_function_privilege(p.oid,'EXECUTE'), false)
		FROM (SELECT to_regprocedure('kaname.authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer)') AS oid) entry
		LEFT JOIN pg_proc p ON p.oid=entry.oid
		LEFT JOIN pg_namespace n ON n.oid=p.pronamespace`).Scan(&present, &valid)
	if err != nil {
		return false, err
	}
	if present && !valid {
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	return present, nil
}

func (p *HumanAdmissionParticipant) beginParallelRegistration(ctx context.Context, candidate kaname.RegistrationCandidate) (pgx.Tx, error) {
	contract := 1
	if p.repo.fullContract != nil {
		if !p.repo.fullContractMatches(p.bundle) {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
		contract = 2
	}
	tx, err := p.beginCeremonyTx(ctx, ceremonyWriterTx())
	if err != nil {
		return nil, err
	}
	id := p.bundle.Identity()
	var admittedAt time.Time
	err = tx.QueryRow(ctx, `SELECT kaname.authority_parallel_registration_enter_v1($1,$2,$3,$4,$5,$6,$7)`,
		string(candidate.UserID), string(candidate.Email), string(candidate.ExternalID),
		id.ModelID, id.CatalogID, id.ProjectorVersion, contract).Scan(&admittedAt)
	if err == nil && p.repo.fullContract != nil {
		err = p.repo.fullContract.profile.ConfirmPublication(ctx, tx)
	}
	if err == nil {
		return &parallelRegistrationTx{Tx: tx}, nil
	}
	rollbackErr := policyRollback(ctx, tx)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "P10R1" {
		// An occupied address or a wider source census uses ordinary admission.
		// That transaction reads the current facts under the original locks.
		return nil, rollbackErr
	}
	if pgErr != nil && pgErr.Code == "42883" && rollbackErr == nil {
		// A running participant can outlive a schema rollback. Only absence
		// of the entry permits the old path. A broken installed entry fails.
		present, probeErr := validateParallelRegistrationEntry(ctx, p.repo.master)
		if !present && probeErr == nil {
			return nil, nil
		}
		err = errors.Join(err, probeErr)
	}
	return nil, preparedEntryFailure(err, rollbackErr)
}

func bindParallelRegistration(ctx context.Context, tx pgx.Tx, in kaname.PersonalBootstrapIntent) error {
	encoded, err := json.Marshal(in)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT kaname.authority_parallel_registration_bind_v1($1::jsonb)`, encoded)
	return err
}

// The epoch flush is enqueued after the complete ceremony body. Ordinary
// deferred constraints run before the transaction touches the root epoch.
type parallelRegistrationTx struct {
	pgx.Tx
}

func (tx *parallelRegistrationTx) Commit(ctx context.Context) error {
	if _, err := tx.Exec(ctx, `SELECT kaname.authority_parallel_registration_seal_v1()`); err != nil {
		return err
	}
	return tx.Tx.Commit(ctx)
}
