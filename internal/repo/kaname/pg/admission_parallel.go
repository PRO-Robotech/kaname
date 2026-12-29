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

const (
	immediateSIEMEventDigest    = "78b6d9f3b3aea201cfb8899c3915d65c486e0efe3d61ffd387061625ca02ff1a"
	registrationSIEMEventDigest = "fc3837bf7e1f13c4fb968ce411262c7e34b668c51d85a6c531ef96f4936667e6"
)

// Validate one installed registration protocol on a single catalog snapshot.
// A complete historical stage remains usable after a schema downgrade.
func validateParallelRegistrationEntry(ctx context.Context, pool *pgxpool.Pool) (parallel, ordered bool, err error) {
	var complete bool
	err = pool.QueryRow(ctx, `
		WITH expected(fn,args,result,entry_version,public_entry,prior_digest,carrier_digest,siem_digest) AS (VALUES
			('authority_parallel_registration_enter_v1','{text,text,text,text,text,text,integer}','timestamptz',1,true,
			 '85010d2ea3a419568d5cb11d342d70a6a5843e20532ba18849d3cbaf230f9dfa',NULL,
			 '992b5dffec63c64dab3c68b79080913cea58cfd31184706edaa5423c9ef0d1c5'),
			('authority_parallel_registration_enter_v2','{text,text,text,text,text,text,integer}','timestamptz',2,true,
			 '49322bd353bc67b90a45c5d77f84ed297af36aeb7aa8de5f77a8a4d57788a1cf',NULL,
			 '062eab9bee3305703c84e9f1786620120c15861159cff6aad577cd50839ac6a2'),
			('_authority_parallel_registration_consumer_v2','{text,text[],jsonb,text,text,text,text,text,text,jsonb,integer,text[]}','timestamptz',2,false,
			 '7cc7189b9224797faf8bc8e0330da32b667b7602c30991437ebe5639e757c74b',NULL,NULL),
			('_authority_parallel_registration_protocol_v2','{text,text[],jsonb,text,text,text,text,integer,text,integer,text[]}','timestamptz',2,false,
			 '57797caa78b38f24dfc7a4674569bd6eacd4d5427cc61ffd2cad67828b583b55',NULL,NULL),
			('_authority_parallel_registration_state_v1','{}','jsonb',NULL,false,
			 '173fee1f46d8bd2b3d790733ebb3f5e61c1cd64356945ee18c4118fe7d86129a',NULL,NULL),
			('_authority_parallel_personal_state_v2','{}','jsonb',NULL,false,
			 '4fe8a08e4b26b380058b8bdc5b0e4df4d46de80c66872d5ceaa4964490555c1e',NULL,NULL),
			('authority_policy_carrier_flush','{}','trigger',NULL,false,
			 'a7c37c306eab607cb0946ec362223ac2e7a3aef89eab24adec452287a84c546c',
			 '44d505666892219f81e6982694215597ff8c69b38a251cf8cb7cb0436785b22a',NULL),
			('_authority_parallel_registration_epoch_flush_v1','{}','trigger',NULL,false,
			 '11ebf68f1e3cee2036ea688d39a01892c30e75d3251e185474cfb47846d3eced',
			 '6975f9aba07c3d38dd39eca032208b5ab2916093282eb6da8e73b20db24166f1',
			 'a2d1717e3c63a2e4e9addfc9449cfc02931f9294024996df2b3bdfb1722452c2'),
			('workload_siem_account_event','{}','trigger',NULL,false,
			 '`+immediateSIEMEventDigest+`',NULL,
			 '`+registrationSIEMEventDigest+`'),
			('workload_siem_account_receipt','{}','trigger',NULL,false,
			 'e14096cbbc416f977d7fb4fafc9638f0b5014763b63c5e03512a328709522326',NULL,
			 '9c0db9768cc1f67bf07dbc602a3431e9ae0d8460da718c94a167fec687422670'),
			('workload_siem_after_retention','{}','trigger',NULL,false,
			 '87df9333734cc55e562d7bdb32f8047b2f3a92460096d3322e1efc15afde5db9',NULL,
			 '31de318b3b5a2f97e91776ec3038d7cfa88475128c4854d4e3f7a58d56694032'),
			('_authority_registration_siem_take_v1','{}','bigint',NULL,false,NULL,NULL,
			 '51c7084035c82486310b8a14e850f8d0c0b07d0d7e96604383e43ddcc120814f')
		), siem_triggers(fn,relation,trigger_name,bits,attrs) AS (VALUES
			('workload_siem_account_event','audit_outbox','workload_siem_account_event',5,''),
			('workload_siem_after_retention','audit_outbox','workload_siem_after_retention',40,''),
			('workload_siem_after_retention','audit_outbox_sink_deliveries','workload_siem_after_receipt_truncation',32,''),
			('workload_siem_account_receipt','audit_outbox_sink_deliveries','workload_siem_account_receipt',29,
			  (SELECT string_agg(a.attnum::text,' ' ORDER BY array_position(ARRAY['status','sink_name'],a.attname::text))
			   FROM pg_catalog.pg_attribute a WHERE a.attrelid=to_regclass('kaname.audit_outbox_sink_deliveries')
			     AND NOT a.attisdropped AND a.attname IN ('status','sink_name')))
		), matched AS (
			SELECT e.fn, e.entry_version, p.oid IS NOT NULL AS present, e.prior_digest, e.carrier_digest, e.siem_digest,
				encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') AS digest, coalesce(
				p.proowner=n.nspowner AND p.prokind='f'
				AND p.prosecdef=(e.fn<>'_authority_registration_siem_take_v1' AND (e.public_entry OR e.entry_version IS NULL))
				AND p.provolatile='v' AND p.proparallel='u' AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
				AND p.prorettype=e.result::regtype AND p.pronargdefaults=0 AND p.provariadic=0
				AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
				AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
				AND (e.fn<>'authority_policy_carrier_flush' OR EXISTS (
					SELECT FROM pg_catalog.pg_trigger t
					JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
					WHERE c.relnamespace=n.oid AND c.relname='authority_policy_carrier_pending'
					  AND t.tgname='policy_carrier_flush' AND t.tgfoid=p.oid
					  -- AFTER INSERT FOR EACH ROW (INSERT=4, ROW=1).
					  AND t.tgtype=5 AND t.tgenabled='O' AND NOT t.tgisinternal
					  AND t.tgdeferrable AND t.tginitdeferred AND t.tgnargs=0 AND t.tgqual IS NULL))
				AND NOT EXISTS (
					SELECT FROM siem_triggers e_trigger WHERE e_trigger.fn=e.fn AND NOT EXISTS (
						SELECT FROM pg_catalog.pg_trigger t
						JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
						WHERE c.relnamespace=n.oid AND c.relname=e_trigger.relation AND c.relowner=p.proowner
						  AND c.relkind='r' AND t.tgname=e_trigger.trigger_name AND t.tgfoid=p.oid
						  AND t.tgtype=e_trigger.bits AND t.tgattr::text=e_trigger.attrs
						  AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgconstraint=0
						  AND NOT (t.tgdeferrable OR t.tginitdeferred) AND t.tgnargs=0 AND t.tgqual IS NULL
						  AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL))
				AND CASE WHEN e.public_entry THEN has_function_privilege(p.oid,'EXECUTE')
					ELSE NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
					                 WHERE a.grantee<>p.proowner
					                   AND (e.fn NOT LIKE 'workload_siem_%' OR a.grantee=0)) END,false) AS valid
			FROM expected e LEFT JOIN pg_catalog.pg_namespace n ON n.nspname='kaname'
			LEFT JOIN pg_catalog.pg_proc p ON p.pronamespace=n.oid AND p.proname=e.fn
				AND ARRAY(SELECT unnest(p.proargtypes::oid[]))=e.args::regtype[]::oid[]
		), status AS (
			SELECT bool_or(present) FILTER (WHERE entry_version=1) AS parallel,
				bool_or(present) FILTER (WHERE entry_version=2) AS ordered,
				bool_or(present) FILTER (WHERE entry_version IS NULL AND prior_digest IS NOT NULL
					AND fn NOT LIKE 'workload_siem_%' AND fn<>'authority_policy_carrier_flush') AS parallel_helpers,
				bool_or(present) FILTER (WHERE fn='_authority_registration_siem_take_v1') AS siem_helper,
				bool_and(valid AND digest=prior_digest) FILTER (WHERE entry_version=1) AS valid_v1,
				bool_and(valid AND digest=prior_digest) FILTER (WHERE entry_version=2) AS valid_v2,
				bool_and(valid AND digest=prior_digest)
					FILTER (WHERE fn LIKE 'workload_siem_%') AS immediate_siem,
				bool_and(valid AND digest=prior_digest)
					FILTER (WHERE entry_version IS NULL AND prior_digest IS NOT NULL AND fn NOT LIKE 'workload_siem_%') AS prior_carrier,
				bool_and(valid AND digest=coalesce(carrier_digest,prior_digest))
					FILTER (WHERE entry_version IS NULL AND prior_digest IS NOT NULL AND fn NOT LIKE 'workload_siem_%') AS current_carrier,
				bool_and(valid AND digest=coalesce(siem_digest,carrier_digest,prior_digest)) AS siem_carrier
			FROM matched
		)
		SELECT parallel, ordered, (parallel AND ordered AND siem_carrier) OR (NOT siem_helper AND (
			(NOT parallel AND NOT ordered AND NOT parallel_helpers) OR
			(immediate_siem AND valid_v1 AND (NOT ordered OR valid_v2) AND (prior_carrier OR (ordered AND current_carrier)))))
		FROM status`).Scan(&parallel, &ordered, &complete)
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
	finishBegin := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationPoolBegin)
	tx, err := p.beginCeremonyTx(ctx, ceremonyWriterTx())
	finishBegin()
	if err != nil {
		return nil, err
	}
	id := p.bundle.Identity()
	var admittedAt time.Time
	entry := `SELECT kaname.authority_parallel_registration_enter_v1($1,$2,$3,$4,$5,$6,$7)`
	if p.orderedRegistration {
		entry = `SELECT kaname.authority_parallel_registration_enter_v2($1,$2,$3,$4,$5,$6,$7)`
	}
	finishEntry := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationParallelEntry)
	err = tx.QueryRow(ctx, entry,
		string(candidate.UserID), string(candidate.Email), string(candidate.ExternalID),
		id.ModelID, id.CatalogID, id.ProjectorVersion, contract).Scan(&admittedAt)
	finishEntry()
	if err == nil && p.repo.fullContract != nil {
		err = p.repo.fullContract.profile.ConfirmPublication(ctx, tx)
	}
	if err == nil {
		return &parallelRegistrationTx{Tx: tx}, nil
	}
	finishRollback := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationEntryRollback)
	rollbackErr := policyRollback(ctx, tx)
	finishRollback()
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "P10R1" {
		kaname.NoteRegistrationP10R1(ctx)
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
	finishSeal := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationSeal)
	_, err := tx.Exec(ctx, `SELECT kaname.authority_parallel_registration_seal_v1()`)
	finishSeal()
	if err != nil {
		return err
	}
	return commitRegistrationTx(ctx, tx.Tx)
}
