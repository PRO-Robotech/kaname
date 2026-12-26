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

// Check the whole registration entry in one catalog snapshot. The prior
// release can still use v1 on the expanded schema. A partial v2 installation
// must never look like a rollback to v1.
func validateParallelRegistrationEntry(ctx context.Context, pool *pgxpool.Pool) (parallel, ordered bool, err error) {
	var complete bool
	err = pool.QueryRow(ctx, `
		WITH expected(signature,digest,public_entry,original) AS (VALUES
			('kaname.authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer)',
			 '85010d2ea3a419568d5cb11d342d70a6a5843e20532ba18849d3cbaf230f9dfa',true,true),
			('kaname.authority_parallel_registration_enter_v2(text,text,text,text,text,text,integer)',
			 '49322bd353bc67b90a45c5d77f84ed297af36aeb7aa8de5f77a8a4d57788a1cf',true,false),
			('kaname._authority_parallel_registration_consumer_v2(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer,text[])',
			 '7cc7189b9224797faf8bc8e0330da32b667b7602c30991437ebe5639e757c74b',false,false),
			('kaname._authority_parallel_registration_protocol_v2(text,text[],jsonb,text,text,text,text,integer,text,integer,text[])',
			 '57797caa78b38f24dfc7a4674569bd6eacd4d5427cc61ffd2cad67828b583b55',false,false)
		), entries AS (
			SELECT e.original, p.oid IS NOT NULL AS present, coalesce(
				p.proowner=n.nspowner AND n.nspname='kaname' AND p.prosecdef=e.public_entry AND p.prokind='f'
				AND p.provolatile='v' AND p.proparallel='u' AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
				AND p.prorettype='timestamptz'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
				AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
				AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
				AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
				AND CASE WHEN e.public_entry THEN has_function_privilege(p.oid,'EXECUTE')
					ELSE NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
					                 WHERE a.grantee<>p.proowner) END,false) AS valid
			FROM expected e LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
			LEFT JOIN pg_namespace n ON n.oid=p.pronamespace
		)
		SELECT bool_or(original AND present), bool_or(NOT original AND present),
			NOT bool_or(present) OR
			(bool_or(original AND valid) AND (NOT bool_or(NOT original AND present) OR bool_and(valid)))
		FROM entries`).Scan(&parallel, &ordered, &complete)
	if err != nil {
		return false, false, err
	}
	if !complete {
		return false, false, kaname.ErrSemanticIdentityUnavailable
	}
	return parallel, ordered, nil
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
	entry := `SELECT kaname.authority_parallel_registration_enter_v1($1,$2,$3,$4,$5,$6,$7)`
	if p.orderedRegistration {
		entry = `SELECT kaname.authority_parallel_registration_enter_v2($1,$2,$3,$4,$5,$6,$7)`
	}
	err = tx.QueryRow(ctx, entry,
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
		present, ordered, probeErr := validateParallelRegistrationEntry(ctx, p.repo.master)
		if probeErr == nil && !present {
			return nil, nil
		}
		if probeErr == nil && p.orderedRegistration && !ordered {
			// Down removed v2 but kept the parallel v1 entry. Reopen once
			// with the original order after the confirmed rollback. Keep
			// this participant immutable for peers and a later re-upgrade.
			previous := *p
			previous.orderedRegistration = false
			return previous.beginParallelRegistration(ctx, candidate)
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
