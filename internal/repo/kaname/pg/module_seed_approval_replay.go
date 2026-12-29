// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
)

// replayEmptyImageSeedApproval only reads an approval for the installed
// unpublished image in Gen1 or FULL. A miss goes through the original staging
// transaction after all locks here have been released.
func (r *Repository) replayEmptyImageSeedApproval(ctx context.Context, plan *moduleseed.SignedPlan,
	revision *int64, target ModuleSeedApprovalTarget,
) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, authorityLifecycleDeadline)
	defer cancel()
	options := pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite}
	var tx pgx.Tx
	var err error
	if target.WriterContract == 2 {
		// A managed FULL initializer must validate its handoff in this transaction.
		tx, err = initializationtx.Begin(ctx, r.master.BeginTx, options)
	} else {
		tx, err = r.master.BeginTx(ctx, options)
	}
	if err != nil {
		return "", err
	}
	approvalID, proofErr := readEmptyImageSeedApproval(ctx, tx, plan, revision, target)
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	if err := tx.Rollback(cleanup); err != nil {
		return "", errors.Join(proofErr, err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if proofErr != nil {
		// The existing writer makes its own admission decision in a fresh
		// transaction. A failed proof never returns a stored receipt.
		return "", nil
	}
	return approvalID, nil
}

func readEmptyImageSeedApproval(ctx context.Context, tx pgx.Tx, plan *moduleseed.SignedPlan,
	revision *int64, target ModuleSeedApprovalTarget,
) (string, error) {
	if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp; SET LOCAL lock_timeout = '2s'`); err != nil {
		return "", err
	}
	var ownerBarrier bool
	if err := tx.QueryRow(ctx, `
SELECT CASE WHEN current_user=session_user AND current_setting('role')='none'
 AND current_setting('session_replication_role')='origin' AND NOT pg_is_in_recovery()
 AND EXISTS (SELECT FROM pg_roles r JOIN pg_class c ON c.relowner=r.oid
             WHERE c.oid=to_regclass('kaname.authority_writer_protocol')
               AND r.rolname=session_user AND r.rolcanlogin)
 THEN pg_try_advisory_xact_lock_shared(1262569283,0) ELSE false END`).Scan(&ownerBarrier); err != nil || !ownerBarrier {
		return "", err
	}
	// Take the lifecycle barrier before the locks that stabilize the live catalog,
	// approval and absence of a publication. SHARE allows concurrent SELECTs.
	if _, err := tx.Exec(ctx, `
LOCK TABLE ONLY kaname.catalog_module, ONLY kaname.catalog_resource, ONLY kaname.catalog_verb,
 ONLY kaname.authority_module_seed_approval, ONLY kaname.publication_model_revision,
 ONLY kaname.authority_publication_activation IN SHARE MODE NOWAIT`); err != nil {
		return "", err
	}
	// PostgreSQL requires a read-write transaction to acquire SHARE table locks.
	// Once held, put the transaction in read-only mode for the proof itself.
	if _, err := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); err != nil {
		return "", err
	}
	var approvalID string
	if err := tx.QueryRow(ctx, emptyImageSeedApprovalSQL, revision, plan.DocumentDigest(),
		plan.RawDigest(), plan.EffectDigest(), target.ModelID, target.CatalogID, target.ProjectorVersion, target.WriterContract,
	).Scan(&approvalID); err != nil {
		return "", err
	}
	rows, err := authorityCatalogSnapshot(ctx, tx)
	if err != nil {
		return "", err
	}
	canonical, err := catalog.CanonicalJSON(rows)
	if err != nil {
		return "", err
	}
	if fmt.Sprintf("%x", sha256.Sum256(canonical)) != target.CatalogID {
		return "", nil
	}
	return approvalID, nil
}

// The read path depends on the staging relation and functions installed by
// the Registry delivery migration. INSERT checks defaults and constraints
// before it can take the ON CONFLICT branch, so schema drift defers to it.
// Drain also checks the full protocol guard footprint.
const emptyImageSeedApprovalSQL = `
WITH protocol_guards AS MATERIALIZED (
 SELECT c.relname::text AS name,t.tgfoid,t.tgenabled,t.tgisinternal,t.tgtype
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='kaname' AND t.tgfoid IN ('kaname.authority_protocol_statement_guard()'::regprocedure,
                                        'kaname.authority_protocol_row_guard()'::regprocedure)
), expected_guards AS (
 SELECT kaname.authority_protocol_tables() AS names
), seed_columns(name,type_name,required) AS (VALUES
 ('approval_id','uuid',true), ('module','text',true), ('selection','text',true),
 ('document_revision','bigint',false), ('document_digest','text',true), ('raw_digest','text',true),
 ('effect_digest','text',true), ('actions','jsonb',true), ('action_wire','bytea',false),
 ('declared_role_sources','jsonb',false), ('role_witness','jsonb',true), ('writer_contract','integer',true),
 ('model_id','text',true), ('catalog_id','text',true), ('projector_version','text',true),
 ('publication_revision','bigint',false), ('publication_digest','text',false), ('publication_catalog_witness','jsonb',false)
), seed_checks(suffix,definition) AS (VALUES
 ('module_check',$check$CHECK ((module ~ '^[a-z][a-z0-9-]*$'::text))$check$),
 ('selection_check',$check$CHECK (((selection = 'delivered'::text) OR ((selection = 'image-own'::text) AND (module = 'iam'::text))))$check$),
 ('document_revision_check','CHECK ((document_revision > 0))'),
 ('document_digest_check',$check$CHECK ((document_digest ~ '^sha256:[0-9a-f]{64}$'::text))$check$),
 ('raw_digest_check',$check$CHECK ((raw_digest ~ '^sha256:[0-9a-f]{64}$'::text))$check$),
 ('effect_digest_check',$check$CHECK ((effect_digest ~ '^sha256:[0-9a-f]{64}$'::text))$check$),
 ('actions_check','CHECK (kaname._authority_module_seed_actions_valid_v1(actions))'),
 ('action_wire_check','CHECK ((action_wire IS NULL))'),
 ('declared_role_sources_check','CHECK ((declared_role_sources IS NULL))'),
 ('role_witness_check',$check$CHECK ((jsonb_typeof(role_witness) = 'object'::text))$check$),
 ('writer_contract_check','CHECK ((writer_contract = ANY (ARRAY[1, 2])))'),
 ('model_id_check',$check$CHECK ((model_id ~ '^[0-9a-f]{64}$'::text))$check$),
 ('catalog_id_check',$check$CHECK ((catalog_id ~ '^[0-9a-f]{64}$'::text))$check$),
 ('projector_version_check',$check$CHECK ((projector_version <> ''::text))$check$),
 ('catalog_witness',$check$CHECK ((((publication_catalog_witness IS NOT NULL) = ((selection = 'delivered'::text) AND (publication_revision IS NOT NULL))) AND ((publication_catalog_witness IS NULL) OR (jsonb_typeof(publication_catalog_witness) = 'object'::text))))$check$),
 ('publication',$check$CHECK ((((publication_revision IS NULL) AND (publication_digest IS NULL)) OR ((writer_contract = 2) AND (publication_revision IS NOT NULL) AND (publication_revision > 0) AND (publication_digest IS NOT NULL) AND (publication_digest = ('sha256:'::text || model_id)))))$check$)
), seed_functions(signature,body_hash,volatility,result_type,language) AS (VALUES
 ('kaname.authority_module_seed_approval_stage_v1(text,text,bigint,text,text,text,bytea,integer,text,text,text,bigint,text,jsonb)',
  '3c6737521a3a18941ba509206ceeefc16c86d4b4b2235cbd5a192f54408c2c22','v','uuid','plpgsql'),
 ('kaname._authority_module_seed_approval_guard_v1()',
  '0f6c099dabbf8164a4aefa35722b566c83512f41c9de66896c0ea8bd039dee28','v','trigger','plpgsql'),
 ('kaname._authority_module_seed_actions_valid_v1(jsonb)',
  '4a4a65fe3d32a81a34c034eb011a4f3a3e7e02423749b565ab64fb365a55c3a5','i','boolean','plpgsql'),
 ('kaname._authority_module_seed_role_snapshot_v1(text,jsonb,text,text,text,text,jsonb)',
  '9db5f2a5d76b67515546a0c32401fb8376ffba13c4aa8d5b19e3f542be8106a8','v','jsonb','plpgsql'),
 ('kaname._authority_module_seed_execute_profile_v1(integer,text,text,text,bigint,text)',
  '695f9e5005179652e52ec6f0f73cf99f9f894ea75b9e8aedc313026168a65bb8','s','boolean','sql'),
 ('kaname._authority_user_unblock_enrollment_profile_v1(text,text,text,bigint,text)',
  '23c8020929595f34a44eff5d93a9935f78a7b036b531f50f8e839cb272e0610e','s','boolean','sql')
)
SELECT a.approval_id::text
FROM ONLY kaname.authority_module_seed_approval a
JOIN ONLY kaname.catalog_module m ON m.module=a.module AND m.live
JOIN pg_class ledger ON ledger.oid=a.tableoid
JOIN pg_namespace n ON n.oid=ledger.relnamespace
CROSS JOIN expected_guards g
WHERE a.module='iam' AND a.selection='image-own' AND a.writer_contract=$8
 AND a.document_revision IS NOT DISTINCT FROM $1::bigint AND a.document_digest=$2 AND a.raw_digest=$3
 AND a.effect_digest=$4 AND a.actions='[]'::jsonb AND a.role_witness='{}'::jsonb
 AND a.declared_role_sources IS NULL AND a.action_wire IS NULL
 AND (a.model_id,a.catalog_id,a.projector_version)=($5,$6,$7)
 AND a.publication_revision IS NULL AND a.publication_digest IS NULL AND a.publication_catalog_witness IS NULL
 AND current_user=session_user AND current_setting('role')='none'
 AND current_setting('session_replication_role')='origin' AND pg_trigger_depth()=0
 AND NOT pg_is_in_recovery() AND EXISTS (SELECT FROM pg_roles r JOIN pg_class c ON c.relowner=r.oid
     WHERE r.rolname=session_user AND r.rolcanlogin AND c.oid='kaname.authority_writer_protocol'::regclass)
 AND n.nspowner=ledger.relowner AND ledger.relowner=current_user::regrole
 AND ledger.relkind='r' AND ledger.relpersistence='p'
 AND NOT (ledger.relrowsecurity OR ledger.relforcerowsecurity OR ledger.relispartition OR ledger.relhasrules)
 AND NOT EXISTS (SELECT FROM pg_inherits i WHERE ledger.oid IN (i.inhrelid,i.inhparent))
 AND has_table_privilege(ledger.oid,'INSERT')
 AND NOT EXISTS (SELECT FROM aclexplode(coalesce(ledger.relacl,acldefault('r',ledger.relowner))) acl
                 WHERE acl.grantee<>ledger.relowner)
 AND NOT EXISTS (SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) acl
                 WHERE col.attrelid=ledger.oid AND acl.grantee<>ledger.relowner)
 AND (SELECT count(*) FROM pg_attribute col WHERE col.attrelid=ledger.oid AND col.attnum>0 AND NOT col.attisdropped)
      =(SELECT count(*) FROM seed_columns)
 AND NOT EXISTS (
     SELECT FROM seed_columns e WHERE NOT EXISTS (
      SELECT FROM pg_attribute col LEFT JOIN pg_attrdef d ON d.adrelid=col.attrelid AND d.adnum=col.attnum
      WHERE col.attrelid=ledger.oid AND col.attnum>0 AND NOT col.attisdropped
       AND col.attname=e.name AND col.atttypid=to_regtype(e.type_name) AND col.atttypmod=-1
       AND col.attnotnull=e.required AND col.attgenerated='' AND col.attidentity=''
       AND col.attcollation=CASE WHEN e.type_name='text' THEN 'pg_catalog."C"'::regcollation::oid ELSE 0::oid END
       AND CASE WHEN e.name='approval_id' THEN pg_get_expr(d.adbin,d.adrelid)='gen_random_uuid()' ELSE d.oid IS NULL END
     )
 )
 AND (SELECT count(*) FROM pg_constraint c WHERE c.conrelid=ledger.oid AND c.contype='c')=(SELECT count(*) FROM seed_checks)
 AND NOT EXISTS (
     SELECT FROM seed_checks e WHERE NOT EXISTS (
      SELECT FROM pg_constraint c WHERE c.conrelid=ledger.oid AND c.contype='c' AND c.convalidated
       AND c.conname='authority_module_seed_approval_'||e.suffix AND pg_get_constraintdef(c.oid)=e.definition
     )
 )
 AND EXISTS (
     SELECT FROM pg_constraint c JOIN pg_index i ON i.indexrelid=c.conindid
     WHERE c.conrelid=ledger.oid AND c.conname='authority_module_seed_approval_document'
       AND c.contype='u' AND c.convalidated AND NOT c.condeferrable
       AND i.indisvalid AND i.indisready AND i.indisunique AND i.indnullsnotdistinct
       AND ARRAY(SELECT col.attname::text FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum,pos)
                 JOIN pg_attribute col ON col.attrelid=c.conrelid AND col.attnum=k.attnum ORDER BY k.pos)
           =ARRAY['module','selection','document_digest','raw_digest','writer_contract','model_id','catalog_id',
                  'projector_version','document_revision','publication_revision','publication_digest']
 )
 AND (SELECT count(*) FROM pg_trigger t WHERE t.tgrelid=ledger.oid)=2
 AND NOT EXISTS (
     SELECT FROM (VALUES ('authority_module_seed_approval_insert',7),('authority_module_seed_approval_immutable',58)) e(name,kind)
     WHERE NOT EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=ledger.oid
       AND t.tgname=e.name AND t.tgtype=e.kind AND t.tgenabled='A' AND NOT t.tgisinternal
       AND t.tgfoid='kaname._authority_module_seed_approval_guard_v1()'::regprocedure
       AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgattr=''::int2vector)
 )
 AND (SELECT array_agg(DISTINCT name COLLATE "C" ORDER BY name COLLATE "C") FROM protocol_guards)=g.names
 AND (SELECT count(*) FROM protocol_guards WHERE name=ANY(g.names) AND tgenabled IN ('O','A') AND NOT tgisinternal
       AND ((tgfoid='kaname.authority_protocol_statement_guard()'::regprocedure AND tgtype=62)
         OR (tgfoid='kaname.authority_protocol_row_guard()'::regprocedure AND tgtype=31)))=2*cardinality(g.names)
 AND CASE WHEN NOT EXISTS (
     SELECT FROM seed_functions e WHERE NOT EXISTS (
      SELECT FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
      WHERE p.oid=to_regprocedure(e.signature) AND p.pronamespace=n.oid
       AND p.proowner=ledger.relowner AND p.prokind='f' AND p.provolatile::text=e.volatility
       AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
       AND p.prorettype=to_regtype(e.result_type) AND l.lanname=e.language AND p.proparallel='u'
       AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
       AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.pronargdefaults=0 AND p.provariadic=0
       AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.body_hash AND has_function_privilege(p.oid,'EXECUTE')
       AND NOT EXISTS (SELECT FROM pg_proc o WHERE o.pronamespace=p.pronamespace AND o.proname=p.proname AND o.oid<>p.oid)
       AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
                       WHERE acl.grantee<>p.proowner)
     )
 ) THEN
    $4='sha256:'||encode(sha256(convert_to('kaname/module-seed/effect/v1','UTF8')||
        decode('00','hex')||convert_to('iam','UTF8')||decode('00','hex')||convert_to('[]','UTF8')),'hex')
    AND kaname._authority_module_seed_execute_profile_v1($8,$5,$6,$7,0,'') IS TRUE
    AND kaname._authority_module_seed_actions_valid_v1(a.actions) IS TRUE
    AND kaname._authority_module_seed_role_snapshot_v1('iam',a.actions,$5,$6,$7,'image-own','{}')=a.role_witness
 ELSE false END`
