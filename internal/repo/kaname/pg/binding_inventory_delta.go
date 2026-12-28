// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	bindingProjectDeltaCapture      = "kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer)"
	bindingScopedDeltaCapture       = "kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)"
	bindingProjectDeltaRebase       = "kaname.authority_binding_stage_rebase_delta_v1(text,jsonb,bigint,uuid,integer,integer)"
	bindingAccountDeltaRebase       = "kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer)"
	bindingPublicationDeltaMark     = "kaname.authority_binding_stage_mark_publication_v1(text,jsonb,integer,integer)"
	bindingPublicationDeltaRebase   = "kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer)"
	bindingVerificationRebase       = "kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)"
	bindingProjectCreationRebase    = "kaname.authority_binding_stage_rebase_publication_v3(text,text[],jsonb,bigint,uuid,integer,integer)"
	bindingInviteConfirmationRebase = "kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)"
)

func (s *bindingSequenceCapture) findRegistrationDeltaCapability(ctx context.Context, scope domain.Scope) error {
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued {
		return nil
	}
	if claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return seed.ErrBindingClaimLost
	}
	var legacyCapture, legacyCaptureBody, rebase, rebaseBody string
	var needsFollowOn bool
	switch scope {
	case domain.ScopeProject:
		legacyCapture = bindingProjectDeltaCapture
		legacyCaptureBody = "596520e40670de4f300b1ed64a074606ae5813384a846f984e779083424f8643"
		rebase = bindingProjectDeltaRebase
		rebaseBody = "3a35436b6f3e6b5525786d1e31f96be3b622963944d8a3b5716197e061492917"
		needsFollowOn = true
	case domain.ScopeAccount:
		rebase = bindingAccountDeltaRebase
		rebaseBody = "48058dcef2ccb0dc301a003107188ce75b1ac092e7b93475d1cdf4b9a031d8d1"
	default:
		return nil
	}
	// Count each catalog candidate even when it is absent. Both scopes
	// check scoped capture and rebase, publication mark and rebase, and verification rebase.
	catalogRows := 5
	var creationRebase string
	if needsFollowOn {
		// Legacy capture, require-follow-on, creation rebase, both producers,
		// the trigger, the journal, and four indexes.
		catalogRows += 11
		// Invitation reader and its two helpers, four producer routines,
		// two triggers, the journal and its two indexes.
		catalogRows += 12
		// Projection capture, reader, and owner-only proof.
		catalogRows += 3
		creationRebase = bindingProjectCreationRebase
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, catalogRows, 1); err != nil {
		return err
	}
	const scopedCaptureBody = "7b5ae9329e901cbb22a8333e3ca0f6ef20010c1224b4275f7c80aede87626d16"
	const publicationMarkBody = "ecbd890ecf412d554d670bb2aa2e583b9659098cbbf383001927f984385b7677"
	const publicationRebaseBody = "8b83269d743b02b473b5e7df4aefe54d1fdbb35bd684f5948ee0c97636ce4daf"
	const verificationBody = "e2f6166a8538da0fd7eb61dc7fe2c09a8e3b99428c3f53a18dd1083097ce43e2"
	const creationBody = "c451a12ad4b65ba9a9470a8c922ae65a802fb3ee03a1f9822c61118e65dd7ab9"
	var legacy, scoped, rebaseReady, publication, installed, verified, creationInstalled, creationVerified bool
	const creationProducer = "361b43bf39d689a60f7a1ed460637eaac363d26243ac81bec613455253bd7d6d"
	const inviteTriggerWhen = "(((new.scope <> ''::text) AND (new.revision = 1) AND (to_regclass('pg_temp.kaname_invite_confirmation_epoch'::text) IS NOT NULL)))"
	const inviteConfirmationBody = "5e28bd4fbef99be5cae649dfa6664199e672e3cf5edbca799f6b4ffba6ab777f"
	var creationConsistent, inviteInstalled, inviteConsistent bool
	var projectionState string
	if err := s.parents.tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE signature=$1)=1,
      count(*) FILTER (WHERE signature=$5)=1, count(*) FILTER (WHERE signature=$3)=1 AND (NOT $7::boolean
      OR pg_catalog.to_regprocedure('kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)') IS NOT NULL),
      count(*) FILTER (WHERE signature IN ($8,$10))=2,
      pg_catalog.to_regprocedure($12) IS NOT NULL, count(*) FILTER (WHERE signature=$12)=1,
      pg_catalog.to_regprocedure(nullif($14::text,'')) IS NOT NULL, count(*) FILTER (WHERE signature=$14)=1,
      CASE WHEN $14::text='' THEN true ELSE
        (SELECT CASE WHEN pg_catalog.to_regprocedure($14) IS NULL THEN count(*)=0
                     ELSE count(*)=7 AND bool_and(valid IS TRUE) END
         FROM (
           SELECT c.relkind='r' AND c.relpersistence='p' AS valid
           FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace ns ON ns.oid=c.relnamespace
           WHERE ns.nspname='kaname_reconcile' AND c.relname='binding_account_create_delta'
           UNION ALL
           SELECT c.relkind='i' AND am.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
               AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indnkeyatts=i.indnatts
               AND CASE WHEN w.index_name='binding_account_create_delta_pkey'
                     THEN i.indisprimary AND i.indisunique AND i.indimmediate
                       AND EXISTS (SELECT FROM pg_catalog.pg_constraint k
                                   WHERE k.conindid=i.indexrelid AND k.conrelid=i.indrelid AND k.conname=c.relname
                                     AND k.contype='p' AND NOT k.condeferrable AND k.convalidated)
                     ELSE NOT i.indisunique END
               AND parent.relnamespace=ns.oid AND parent.relname=w.relation
               AND w.keys=ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum,n)
                                JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
                                JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
                                WHERE NOT a.attisdropped AND a.attcollation=i.indcollation[k.n::integer-1]
                                  AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid
                                ORDER BY k.n)
           FROM (VALUES
              ('kaname_reconcile','binding_account_create_delta_pkey','binding_account_create_delta',ARRAY['slot']),
              ('kaname_reconcile','binding_account_create_delta_xid','binding_account_create_delta',ARRAY['generation','event_xid']),
              ('kaname','binding_account_create_pointer_subject','resource_registration_pointer',ARRAY['subject']),
              ('kaname','binding_account_create_mirror_parent','resource_mirror',ARRAY['parent_account_id'])
           ) AS w(schema_name,index_name,relation,keys)
           JOIN pg_catalog.pg_namespace ns ON ns.nspname=w.schema_name
           JOIN pg_catalog.pg_class c ON c.relnamespace=ns.oid AND c.relname=w.index_name
           LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
           LEFT JOIN pg_catalog.pg_class parent ON parent.oid=i.indrelid
           LEFT JOIN pg_catalog.pg_am am ON am.oid=c.relam
           UNION ALL
           SELECT p.proowner=n.nspowner AND p.prosecdef AND p.prorettype='trigger'::regtype
              AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$16
           FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
           WHERE p.oid=pg_catalog.to_regprocedure('kaname._authority_binding_record_account_create_v1()')
           UNION ALL
           SELECT t.tgtype=5 AND t.tgenabled='A' AND t.tgdeferrable AND t.tginitdeferred AND t.tgqual IS NULL
              AND t.tgfoid=pg_catalog.to_regprocedure('kaname._authority_binding_record_account_create_v1()')
           FROM pg_catalog.pg_trigger t
           WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_account_create_delta'
         ) AS parts)
        AND (pg_catalog.to_regprocedure($14) IS NULL OR EXISTS (
          SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          WHERE p.proowner=n.nspowner AND p.oid=pg_catalog.to_regprocedure('kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)')
          AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
          AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
          AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
          AND p.prorettype='void'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')='51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5'
        ))
      END,
      $7::boolean AND pg_catalog.to_regprocedure($17) IS NOT NULL,
      `+bindingInviteConfirmationCatalog+`,
      `+bindingProjectionCatalog+`
    FROM (VALUES (nullif($1::text,''),$2::text),($3::text,$4::text),($5::text,$6::text),
       ($8::text,$9::text),($10::text,$11::text),($12::text,$13::text),(nullif($14::text,''),$15::text)) expected(signature,body_sha)
    JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(expected.signature)
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE p.proowner=n.nspowner AND p.prokind='f' AND p.prosecdef AND p.provolatile='v'
      AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=expected.body_sha`,
		legacyCapture, legacyCaptureBody, rebase, rebaseBody, bindingScopedDeltaCapture, scopedCaptureBody, needsFollowOn,
		bindingPublicationDeltaMark, publicationMarkBody, bindingPublicationDeltaRebase, publicationRebaseBody,
		bindingVerificationRebase, verificationBody, creationRebase, creationBody, creationProducer,
		bindingInviteConfirmationRebase, inviteConfirmationBody, inviteTriggerWhen,
		bindingProjectionCapture, bindingProjectionCaptureBody, bindingProjectionRebase, bindingProjectionRebaseBody,
		bindingProjectionProof, bindingProjectionProofBody).
		Scan(&legacy, &scoped, &rebaseReady, &publication, &installed, &verified, &creationInstalled, &creationVerified,
			&creationConsistent, &inviteInstalled, &inviteConsistent, &projectionState); err != nil {
		return err
	}
	// An older schema may lack v2. An installed but unusable verifier
	// (including its required capture and v1 compatibility routines) is a
	// contract error, never evidence that the migration was rolled back.
	if installed && !(verified && scoped && rebaseReady && publication) {
		return kaname.ErrSourceUnconfirmed
	}
	// A partial installation must not silently choose an earlier verifier.
	// When present, the SQL owner rechecks the producer under the DDL lock.
	if !creationConsistent || (creationInstalled && !(creationVerified && verified)) {
		return kaname.ErrSourceUnconfirmed
	}
	if needsFollowOn && (!inviteConsistent || (inviteInstalled && !creationVerified)) {
		return kaname.ErrSourceUnconfirmed
	}
	switch projectionState {
	case "absent":
	case "valid":
		if !needsFollowOn || !inviteInstalled {
			return kaname.ErrSourceUnconfirmed
		}
		s.projectionDeltaCapable = true
	default:
		return kaname.ErrSourceUnconfirmed
	}
	s.inviteConfirmationDeltaReady = inviteInstalled && inviteConsistent
	s.projectCreationDeltaReady = creationVerified
	s.verificationDeltaReady = verified
	s.registrationDeltaCapable = legacy && rebaseReady
	s.registrationDeltaScoped = scoped && rebaseReady
	s.registrationDeltaAccount = s.registrationDeltaScoped && scope == domain.ScopeAccount
	s.registrationDeltaPublication = s.registrationDeltaScoped && publication
	return nil
}

// Probe the whole invitation migration, including debris left after a partial
// rollback. The owner verifier rechecks the journal and producers at replay.
const bindingInviteConfirmationCatalog = `CASE WHEN NOT $7::boolean THEN true ELSE
    (SELECT CASE WHEN pg_catalog.to_regprocedure($17) IS NULL THEN count(*)=0
                 ELSE count(*)=12 AND bool_and(valid IS TRUE) END
     FROM (
       SELECT p.proowner=n.nspowner AND l.lanname=w.language AND p.prokind='f'
          AND p.prosecdef=w.definer AND p.provolatile::text=w.volatility AND p.proparallel='u'
          AND NOT (p.proisstrict OR p.proleakproof) AND p.prorettype=w.result AND p.proretset=(w.result='record'::regtype)
          AND (NOT p.proretset OR w.is_reader OR (
            p.proargnames[7:14]=ARRAY['event_xid','previous_revision','revision','home_generation',
                'home_previous_revision','home_revision','account_revision','keys']
            AND p.proallargtypes[7:14]=ARRAY['xid8'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,
                'text'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'text[]'::regtype::oid]
            AND p.proargmodes[7:14]=pg_catalog.array_fill('t'::"char",ARRAY[8])))
          AND p.pronargdefaults=0 AND p.provariadic=0 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=w.body_sha
          AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                          WHERE a.grantee<>p.proowner AND (NOT w.is_reader OR a.grantee<>0 OR a.is_grantable))
          AND (NOT w.is_reader OR (
            p.proargnames[8:10]=ARRAY['epochs','logical_rows','logical_reads']
            AND p.proallargtypes[8:10]=ARRAY['jsonb'::regtype::oid,'integer'::regtype::oid,'integer'::regtype::oid]
            AND p.proargmodes[8:10]=ARRAY['t','t','t']::"char"[]
            AND pg_catalog.has_function_privilege(p.oid,'EXECUTE')
            AND EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
                        WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
          )) AS valid
       FROM (VALUES
          ($17::text,$18::text,'plpgsql',true,'v','record'::regtype,true),
          ('kaname._authority_binding_invite_confirmation_reader_ready_v1(boolean)','c8cb746b2bbbbebd09c353349383eec7e99645bfe485db45819c429225ec5e7e','plpgsql',false,'v','boolean'::regtype,false),
          ('kaname._authority_binding_invite_confirmation_history_v1(text,bigint,bigint,pg_snapshot,pg_snapshot,bigint)','854e9ebf2b1e961e331ed2f3d3885236a6baf822f675c1dac4c5a6dbdd088f7f','plpgsql',false,'s','record'::regtype,false),
          ('kaname._authority_binding_invite_confirmation_stage_v1()','3a5c93e970f3b5fcd14da7d7d6547d78c004c38adcf85f13d64cf29d6059e811','sql',false,'s','regclass'::regtype,false),
          ('kaname._authority_binding_invite_confirmation_capture_v1()','2cee940dab531efd24317f29c35409d4413d52e27d0b65675c8acdcfe4fd45bd','plpgsql',true,'v','trigger'::regtype,false),
          ('kaname._authority_binding_invite_confirmation_sources_v1()','89d25fec38b3a6ea71e0c5e576fe25066705dba9724d104511cc5c1a9014c377','sql',false,'s','boolean'::regtype,false),
          ('kaname._authority_binding_record_invite_confirmation_v1()','d1ffffc59e2554fc247a46f98da78f205b0f1413aac3b258b996a7c3037645de','plpgsql',true,'v','trigger'::regtype,false)
       ) w(signature,body_sha,language,definer,volatility,result,is_reader)
       JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(w.signature)
       JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
       JOIN pg_catalog.pg_language l ON l.oid=p.prolang
       UNION ALL
       SELECT c.relowner=n.nspowner AND c.relkind='r' AND c.relpersistence='p'
          AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits h WHERE c.oid IN (h.inhparent,h.inhrelid))
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid=c.oid)
          AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          AND (SELECT bool_and(a.attnotnull AND a.attacl IS NULL AND a.atttypmod=-1
                              AND NOT a.atthasdef AND a.attidentity='' AND a.attgenerated='')
                      AND array_agg(a.attname::text ORDER BY a.attnum)=ARRAY[
                          'slot','generation','event_xid','previous_revision','revision','home_generation',
                          'home_previous_revision','home_revision','account_revision','keys']
                      AND array_agg(a.atttypid ORDER BY a.attnum)=ARRAY[
                          'integer'::regtype::oid,'text'::regtype::oid,'xid8'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,
                          'text'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'text[]'::regtype::oid]
               FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
       FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='kaname_reconcile' AND c.relname='binding_invite_confirmation_delta'
       UNION ALL
       SELECT c.relkind='i' AND am.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
          AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indnkeyatts=i.indnatts
          AND CASE WHEN w.is_primary THEN i.indisprimary AND i.indisunique AND i.indimmediate
                    AND EXISTS (SELECT FROM pg_catalog.pg_constraint k
                                WHERE k.conindid=i.indexrelid AND k.conrelid=i.indrelid AND k.conname=c.relname
                                  AND k.contype='p' AND NOT k.condeferrable AND k.convalidated)
                   ELSE NOT i.indisunique END
          AND parent.relnamespace=c.relnamespace AND parent.relname='binding_invite_confirmation_delta'
          AND w.keys=ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY k(attnum,n)
                           JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
                           JOIN pg_catalog.pg_opclass op ON op.oid=i.indclass[k.n::integer-1]
                           WHERE NOT a.attisdropped AND a.attcollation=i.indcollation[k.n::integer-1]
                             AND op.opcdefault AND op.opcmethod=c.relam AND op.opcintype=a.atttypid
                           ORDER BY k.n)
       FROM (VALUES ('binding_invite_confirmation_delta_pkey',ARRAY['slot'],true),
                    ('binding_invite_confirmation_delta_range',ARRAY['generation','revision'],false)
       ) w(index_name,keys,is_primary)
       JOIN pg_catalog.pg_namespace ns ON ns.nspname='kaname_reconcile'
       JOIN pg_catalog.pg_class c ON c.relnamespace=ns.oid AND c.relname=w.index_name
       LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
       LEFT JOIN pg_catalog.pg_class parent ON parent.oid=i.indrelid
       LEFT JOIN pg_catalog.pg_am am ON am.oid=c.relam
       UNION ALL
       SELECT t.tgtype=16 AND t.tgenabled='O' AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgconstraint=0
          AND t.tgoldtable='invite_epoch_old' AND t.tgnewtable='invite_epoch_new' AND t.tgqual IS NULL
          AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
          AND t.tgfoid=pg_catalog.to_regprocedure('kaname._authority_binding_invite_confirmation_capture_v1()')
       FROM pg_catalog.pg_trigger t
       WHERE t.tgrelid='kaname.users'::regclass AND t.tgname='binding_epoch_invite_capture'
       UNION ALL
       SELECT t.tgtype=5 AND t.tgenabled='A' AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgconstraint<>0
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL AND NOT t.tgisinternal
          AND t.tgdeferrable AND t.tginitdeferred
          AND EXISTS (SELECT FROM pg_catalog.pg_constraint k WHERE k.oid=t.tgconstraint AND k.conrelid=t.tgrelid
                        AND k.contype='t' AND k.condeferrable AND k.condeferred AND k.convalidated)
          AND substring(pg_catalog.pg_get_triggerdef(t.oid,false) FROM ' WHEN (.*) EXECUTE FUNCTION ')=$19::text
          AND t.tgfoid=pg_catalog.to_regprocedure('kaname._authority_binding_record_invite_confirmation_v1()')
       FROM pg_catalog.pg_trigger t
       WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_invite_confirmation_delta'
     ) parts)
  END`

// Discard an expired attempt or replaced epoch generation before competing
// for writer admission. This observation cannot advance either cursor. The
// signed rebase still proves every change since the RR census.
func (s *bindingSequenceCapture) checkLocalAttempt(ctx context.Context, accounts []string, expected map[string]json.RawMessage) error {
	if s == nil || accounts == nil || !s.verificationDeltaReady || !s.registrationDeltaReady || !s.registrationDeltaAccount {
		return nil
	}
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued || claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return seed.ErrBindingClaimLost
	}
	if err := chargeNativePolicyBudget(s.parents.source.budget, len(accounts)+2, 2); err != nil {
		return err
	}
	var observed map[string]json.RawMessage
	var owned bool
	if err := s.parents.source.conn.QueryRow(ctx, `SELECT kaname.authority_binding_epoch_read($1::text[]) AS observed_before_admission,
        EXISTS (SELECT FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$2 AND lease_generation=$3
          AND lease_token=$4::uuid AND lease_until>clock_timestamp() AND completed<$3
          AND requested>=$3 AND applied_generation IS DISTINCT FROM $3)`,
		accounts, string(s.binding), claim.Generation, claim.Token).Scan(&observed, &owned); err != nil {
		return err
	}
	if !owned {
		return seed.ErrBindingClaimLost
	}
	if len(observed["$generation"]) == 0 || !bytes.Equal(observed["$generation"], expected["$generation"]) {
		return &bindingSnapshotConflict{accounts: accounts}
	}
	return nil
}

func verificationLeaseLost(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.ConstraintName == "kaname_binding_verification_lease_v1"
}

func (s *bindingSequenceCapture) rebaseRegistrationDelta(ctx context.Context, tx pgx.Tx, epochs []byte, timing *bindingTimer) ([]byte, error) {
	if s == nil {
		return epochs, nil
	}
	if s.projectionDeltaReady && (!s.projectionDeltaCapable || !s.inviteConfirmationDeltaReady ||
		!s.registrationDeltaReady || s.registrationDeltaAccounts != nil) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if !s.registrationDeltaReady {
		return epochs, nil
	}
	claim, queued := seed.BindingClaimFromContext(ctx)
	if !queued || claim.ID != s.binding || claim.Token == "" || claim.Generation <= 0 {
		return nil, seed.ErrBindingClaimLost
	}
	if s.parents.source.conn != tx.Conn() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	budget := s.parents.source.budget
	var refreshed []byte
	var verifier string
	var conflictStage seed.BindingConflictStage
	var rows, reads int
	var err error
	switch {
	case s.projectionDeltaReady:
		verifier = "v5"
		conflictStage = seed.BindingConflictStageRebasePublicationV5
		err = s.queryOptionalBindingDelta(ctx, tx, bindingProjectionRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v5($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.inviteConfirmationDeltaReady && s.registrationDeltaAccounts == nil:
		verifier = "v4"
		conflictStage = seed.BindingConflictStageRebasePublicationV4
		err = s.queryOptionalBindingDelta(ctx, tx, bindingInviteConfirmationRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v4($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.projectCreationDeltaReady:
		verifier = "v3"
		conflictStage = seed.BindingConflictStageRebasePublicationV3
		err = s.queryOptionalBindingDelta(ctx, tx, bindingProjectCreationRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v3($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.verificationDeltaReady:
		verifier = "v2"
		conflictStage = seed.BindingConflictStageRebasePublicationV2
		err = s.queryOptionalBindingDelta(ctx, tx, bindingVerificationRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v2($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.registrationDeltaPublication:
		conflictStage = seed.BindingConflictStageRebasePublicationV1
		err = s.queryOptionalBindingDelta(ctx, tx, bindingPublicationDeltaRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_publication_v1($1,$2::text[],$3::jsonb,$4,$5::uuid,$6,$7)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, claim.Generation, claim.Token,
				budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	case s.registrationDeltaAccount:
		conflictStage = seed.BindingConflictStageRebaseAccountV1
		err = s.queryOptionalBindingDelta(ctx, tx, bindingAccountDeltaRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_account_delta_v1($1,$2::text[],$3::jsonb,$4,$5)`,
				string(s.binding), s.registrationDeltaAccounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	default:
		conflictStage = seed.BindingConflictStageRebaseProjectV1
		err = s.queryOptionalBindingDelta(ctx, tx, bindingProjectDeltaRebase, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT epochs,logical_rows,logical_reads
    FROM kaname.authority_binding_stage_rebase_delta_v1($1,$2::jsonb,$3,$4::uuid,$5,$6)`,
				string(s.binding), epochs, claim.Generation, claim.Token, budget.RemainingRows(), budget.RemainingReads()).Scan(&refreshed, &rows, &reads)
		})
	}
	if err != nil {
		if preparedCleanupFailed(err) {
			return nil, err
		}
		if verificationLeaseLost(err) {
			return nil, errors.Join(seed.ErrBindingClaimLost, err)
		}
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "40001" && postgres.Message == "binding stage changed" {
			err = errors.Join(&bindingSnapshotConflict{accounts: s.registrationDeltaAccounts}, err)
		}
		return nil, atBindingSnapshotConflict(err, conflictStage)
	}
	if !json.Valid(refreshed) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err = chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return nil, err
	}
	if timing != nil && !s.registrationDeltaAccount && s.registrationDeltaAccounts == nil && timing.sample.Path == "global" {
		timing.sample.ProjectVerifier = verifier
	}
	return refreshed, nil
}

func (s *bindingSequenceCapture) markPublicationSnapshot(ctx context.Context, epochs []byte) error {
	if !s.registrationDeltaReady || !s.registrationDeltaPublication {
		return nil
	}
	budget := s.parents.source.budget
	var rows, reads int
	if err := s.queryOptionalBindingDelta(ctx, s.parents.tx, bindingPublicationDeltaMark, func(run pgx.Tx) error {
		return run.QueryRow(ctx, `SELECT logical_rows,logical_reads
    FROM kaname.authority_binding_stage_mark_publication_v1($1,$2::jsonb,$3,$4)`,
			string(s.binding), epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	}); err != nil {
		return err
	}
	return chargeNativePolicyBudget(budget, rows, reads)
}

// An optional migration can be rolled back after verification on this
// backend. The savepoint allows checking the server's own catalog after a
// top-level undefined-function error without trying to reuse a failed query.
func (s *bindingSequenceCapture) queryOptionalBindingDelta(ctx context.Context, tx pgx.Tx, signature string, query func(pgx.Tx) error) error {
	attempt, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	err = query(attempt)
	if err == nil {
		return attempt.Commit(ctx)
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	rollbackErr := attempt.Rollback(cleanup)
	cancel()
	if rollbackErr != nil {
		// This is the only rollback of the savepoint. ErrTxClosed also
		// leaves the rollback unconfirmed, so do not consult the catalog.
		return &preparedCleanupFailure{cause: err, cleanup: rollbackErr}
	}
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "42883" || postgres.Position == 0 || postgres.Where != "" || postgres.InternalQuery != "" {
		return err
	}
	if budgetErr := chargeNativePolicyBudget(s.parents.source.budget, 1, 1); budgetErr != nil {
		return errors.Join(err, budgetErr)
	}
	var missing bool
	if checkErr := tx.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure($1) IS NULL`, signature).Scan(&missing); checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if missing {
		return errors.Join(&bindingSnapshotConflict{accounts: s.registrationDeltaAccounts}, err)
	}
	return err
}
