-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-binding-verification.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Keep the original increment (including its ordinary fence). Only the
-- owner of that increment may describe the one transition it observed.
CREATE TABLE kaname_reconcile.binding_verification_delta (
    slot integer PRIMARY KEY CHECK(slot BETWEEN 0 AND 4095),
    generation text NOT NULL,
    revision bigint NOT NULL CHECK(revision>0 AND slot=mod(revision,4096)),
    event_xid xid8 NOT NULL,
    user_id text NOT NULL CHECK(user_id<>''),
    account_id text NOT NULL CHECK(account_id<>'')
);
CREATE INDEX binding_verification_delta_range ON kaname_reconcile.binding_verification_delta(generation,revision);
REVOKE ALL ON TABLE kaname_reconcile.binding_verification_delta FROM PUBLIC;

-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='kaname_reconcile.binding_verification_delta'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.binding_verification_delta FROM %I CASCADE',grantee);
    END LOOP;
END;
$acl$;

DO $verify$
BEGIN
    IF EXISTS(SELECT FROM (VALUES
        ('kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)',
         '7b5ae9329e901cbb22a8333e3ca0f6ef20010c1224b4275f7c80aede87626d16'),
        ('kaname.authority_binding_stage_mark_publication_v1(text,jsonb,integer,integer)',
         'ecbd890ecf412d554d670bb2aa2e583b9659098cbbf383001927f984385b7677'),
        ('kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer)',
         '8b83269d743b02b473b5e7df4aefe54d1fdbb35bd684f5948ee0c97636ce4daf'),
        ('kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)',
         '14b6802decb6e3b67a7ae12330abade4262d6f348448fb01b2795fe577e17065'),
        ('kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer)',
         '29e59de3690e89153d0126dade9bbb712327a0ca3f5f836d3e3fb559c14dd9e8'),
        ('kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer)',
         '12146a6b9f1fe9d51b3b1aba297b73305409bf4a484756614468312c99452a0b')
    ) AS expected(signature,digest)
    WHERE NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(expected.signature)
        AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v' AND p.prokind='f'
        AND NOT (p.proisstrict OR p.proleakproof) AND p.proparallel='u'
        AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
        -- Historical public entries may also carry an equivalent default
        -- EXECUTE grant to a named role. Delegation was never required.
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                       WHERE a.grantee NOT IN (0,p.proowner) AND a.is_grantable)
        AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.digest)) THEN
        RAISE EXCEPTION 'binding verification requires the attested stage routines' USING ERRCODE='55000';
    END IF;
    IF NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass
        AND t.tgname='binding_ordinary_root_update' AND t.tgtype=19 AND t.tgenabled='A'
        AND t.tgfoid='kaname._authority_binding_root_update_v1()'::regprocedure
        AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgconstraint=0
        AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL AND t.tgqual IS NULL)
       OR NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_attribute a ON a.attrelid=t.tgrelid
           AND a.attname='revision' AND NOT a.attisdropped
        WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_registration_delta'
          AND t.tgtype=17 AND t.tgenabled='O' AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
          AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgattr=a.attnum::text::int2vector
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL AND t.tgqual IS NULL
          AND t.tgfoid='kaname._authority_binding_record_registration_delta_v1()'::regprocedure)
       OR EXISTS(SELECT FROM (VALUES
        ('kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)', 'void', false, 'v',
         'ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d'),
        ('kaname._authority_binding_record_registration_delta_v1()', 'trigger', true, 'v',
         '0c18300faed9584b0d0abf584321d449941126a8f4ba23c8d73e482c9dd30c3c'),
        ('kaname._authority_binding_local_epochs_match_v1(jsonb,text[],jsonb)', 'boolean', false, 's',
         'e082c48f62038e3bcf2bef3481a3047ca8d6c3843c495ed2b5a4aab1232f6707'),
        ('kaname._authority_binding_root_update_v1()', 'trigger', true, 'v',
         'af75ef3f10a02552684ed8265d567dcabb6d7da074429c7907644900a948dc92'),
        ('kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)', 'void', true, 'v',
         'a1604f1bcc618fa2b91161eebe21f88d20574d81f914e3bf1e051770bde548e0'),
        ('kaname._authority_binding_follow_on_commit_v1()', 'trigger', true, 'v',
         'bed53e106758919c9fb29f30768697c3a192f7b464ca70abac35d182a44f36be')
    ) AS helper(signature,result_type,definer,volatility,digest)
    WHERE NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(helper.signature)
        AND p.proowner=current_user::regrole AND p.prosecdef=helper.definer
        AND p.provolatile=helper.volatility::"char" AND p.prokind='f'
        AND NOT (p.proretset OR p.proisstrict OR p.proleakproof) AND p.proparallel='u'
        AND p.prorettype=to_regtype(helper.result_type) AND p.pronargdefaults=0 AND p.provariadic=0
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=helper.digest)) THEN
        RAISE EXCEPTION 'binding verification continuation or root guard changed' USING ERRCODE='55000';
    END IF;
END;
$verify$;

DO $epoch$
DECLARE
    item record;
    fn regprocedure;
    source text;
    definition text;
    replacement text;
    edit jsonb;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true
       OR NOT EXISTS(SELECT FROM pg_trigger t
           WHERE t.tgrelid='kaname.users'::regclass AND t.tgname='binding_epoch_update'
             AND t.tgfoid='kaname.authority_binding_epoch_changed()'::regprocedure
             AND t.tgtype=16 AND t.tgenabled='O' AND t.tgnargs=0 AND t.tgattr=''::int2vector
             AND t.tgoldtable='old_epoch_rows' AND t.tgnewtable='new_epoch_rows' AND t.tgqual IS NULL
             AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgconstraint=0) THEN
        RAISE EXCEPTION 'binding verification requires the attested epoch trigger' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1,'authority_binding_epoch_changed()',true,'v',
         '9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2',
         '72735b93407019d0de1de3eb333f73ca1f8b196c1c2e4d1e515ed2b13d62cffa',
         jsonb_build_array(jsonb_build_array($old$  IF NOT kaname._authority_parallel_registration_epoch_v1() THEN
   UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope='';$old$,$new$  IF NOT kaname._authority_parallel_registration_epoch_v1() THEN
   DECLARE
    root_revision bigint;
    root_generation text;
   BEGIN
    UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=''
    RETURNING revision,generation INTO STRICT root_revision,root_generation;
    IF TG_RELID='kaname.users'::regclass AND TG_NAME='binding_epoch_update'
       AND TG_WHEN='AFTER' AND TG_LEVEL='STATEMENT' AND TG_OP='UPDATE' AND keys=ARRAY['']::text[] THEN
     -- A multi-row command, even with just one matching change, is unknown.
     INSERT INTO kaname_reconcile.binding_verification_delta(slot,generation,revision,event_xid,user_id,account_id)
     SELECT mod(root_revision,4096)::integer,root_generation,root_revision,pg_current_xact_id(),n.id,n.account_id
     FROM old_epoch_rows o JOIN new_epoch_rows n ON n.id=o.id AND n.account_id=o.account_id
     WHERE n.id<>'' AND n.account_id<>'' AND n.invite_status='ACTIVE' AND n.email IS NOT NULL
       AND o.email_verified_at IS NULL AND isfinite(n.email_verified_at)
       AND (to_jsonb(o)-'email_verified_at')=(to_jsonb(n)-'email_verified_at')
       AND NOT EXISTS(SELECT FROM old_epoch_rows OFFSET 1)
       AND NOT EXISTS(SELECT FROM new_epoch_rows OFFSET 1)
     ON CONFLICT(slot) DO UPDATE SET generation=excluded.generation,revision=excluded.revision,
       event_xid=excluded.event_xid,user_id=excluded.user_id,account_id=excluded.account_id;
    END IF;
   END;$new$))),
        (2,'_authority_crud_storage_v3()',true,'s',
         'b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217',
         '32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8',
         $edits$[["9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2","72735b93407019d0de1de3eb333f73ca1f8b196c1c2e4d1e515ed2b13d62cffa"]]$edits$::jsonb),
        (3,'_authority_full_contract_storage_v3()',true,'s',
         'd934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18',
         '8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f',
         $edits$[["b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217","32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8"]]$edits$::jsonb),
        (4,'authority_metadata_service_account_access_label_ready_v1()',true,'s',
         'f8b9d2e5385333b3b51f2c5c2858273f2e4abef47473de7108d715265691f0e6',
         '2b94e1b2c9d42e089c9106c867ff89d7e4d57268b604940856c99d912f2320f4',
         $edits$[["b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217","32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8"],["d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18","8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f"]]$edits$::jsonb),
        (5,'_authority_metadata_user_exports_v1(oid,boolean)',false,'s',
         'c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b',
         '47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a',
         $edits$[["d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18","8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f"]]$edits$::jsonb),
        (6,'authority_metadata_user_install_v1(regrole,regrole,boolean)',false,'v',
         'dddbb3462043fe00c4ad222bc41bb0cbe62ab7a707be9acd1674dadd6647dce1',
         'bd9492ca918e9e00bf79ef8576150ee96776b0c0b42740e6297d77f79d68e78f',
         $edits$[["c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b","47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a"]]$edits$::jsonb)
    ) AS changes(position,signature,definer,volatility,before_digest,after_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO source,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole
          AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof AND p.proparallel='u'
          AND p.prosecdef=item.definer AND p.provolatile::text=item.volatility
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.before_digest THEN
            RAISE EXCEPTION 'binding verification dependency changed: %',item.signature USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            replacement:=replace(replacement,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'binding verification replacement changed: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding verification dependency graph incomplete' USING ERRCODE='55000';
    END IF;
END;
$epoch$;

CREATE FUNCTION kaname.authority_binding_stage_rebase_publication_v2(p_binding text,p_accounts text[],p_expected jsonb,
    p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $rebase$
DECLARE
    proof jsonb;
    snapshot jsonb;
    dependencies jsonb;
    project_scope boolean;
    held_mvcc pg_snapshot;
    observed_mvcc pg_snapshot;
    actual jsonb;
    old_revision bigint;
    new_revision bigint;
    published_count integer:=0;
    verified_count integer:=0;
    publication_scopes jsonb;
    registrations integer:=0;
    registered_scopes integer:=0;
    registration_bumps numeric;
    covered boolean;
    disjoint boolean;
    receipts_rows constant integer:=3;
    receipts_reads constant integer:=4;
    observed_rows constant integer:=1+coalesce(cardinality(p_accounts),0);
    read_cost integer:=8;
    history_reads constant integer:=6;
    used_rows integer;
BEGIN
    IF current_setting('transaction_isolation')<>'read committed' OR coalesce(p_binding,'')=''
       OR p_rows IS NULL OR p_rows NOT BETWEEN observed_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN read_cost AND 4096 THEN
        RAISE EXCEPTION 'invalid binding publication rebase budget or transaction' USING ERRCODE='54000';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR NOT has_function_privilege((proof->>'invoker_oid')::oid,
            'kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)','EXECUTE')
       OR (p_accounts IS NULL AND proof->>'mode' IS DISTINCT FROM 'global')
       OR (p_accounts IS NOT NULL AND (proof->>'mode' IS DISTINCT FROM 'accounts' OR proof->'accounts' IS DISTINCT FROM to_jsonb(p_accounts))) THEN
        RAISE EXCEPTION 'binding publication rebase requires the signed participant scope' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    project_scope:=jsonb_typeof(snapshot->'delta_keys') IS NOT DISTINCT FROM 'object';
    dependencies:=CASE WHEN project_scope THEN snapshot->'delta_keys' ELSE snapshot->'account_delta_keys' END;
    held_mvcc:=(snapshot->>'publication_mvcc')::pg_snapshot;
    IF snapshot->>'binding_id' IS DISTINCT FROM p_binding OR snapshot->'accounts' IS DISTINCT FROM coalesce(to_jsonb(p_accounts),'null'::jsonb)
       OR jsonb_typeof(dependencies) IS DISTINCT FROM 'object' OR held_mvcc IS NULL
       OR snapshot->>'consumed' IS DISTINCT FROM 'false' OR snapshot->'epochs' IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'binding publication rebase requires its original owner snapshot' USING ERRCODE='42501';
    END IF;
    SELECT kaname.authority_binding_epoch_read(p_accounts),pg_current_snapshot() INTO actual,observed_mvcc;
    IF actual IS DISTINCT FROM p_expected THEN
        old_revision:=(p_expected->>'')::bigint;
        new_revision:=(actual->>'')::bigint;
        read_cost:=read_cost+history_reads;
        IF p_reads<read_cost THEN
            RAISE EXCEPTION 'binding publication rebase read budget exceeded' USING ERRCODE='54000';
        END IF;
        IF actual->'$generation' IS DISTINCT FROM p_expected->'$generation' OR new_revision<old_revision THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE c.oid IN ('kaname_reconcile.binding_publication_delta'::regclass,'kaname_reconcile.binding_registration_delta'::regclass,
                          'kaname_reconcile.binding_verification_delta'::regclass)
           AND c.relowner=current_user::regrole AND n.nspowner=c.relowner
           AND c.relkind='r' AND c.relpersistence='p'
           AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
           AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid)
           AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
           AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
           AND NOT EXISTS(SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) a
                          WHERE col.attrelid=c.oid AND a.grantee<>c.relowner))<>3 THEN
            RAISE EXCEPTION 'binding publication history is untrusted' USING ERRCODE='42501';
        END IF;
        -- One remaining row budget and at most one overflow sentinel for
        -- the entire mixed interval, including new account epoch lookups.
        WITH published AS MATERIALIZED (
            SELECT d.scope,d.revision,d.binding_id,d.group_ids,d.effective_group_ids
            FROM ONLY kaname_reconcile.binding_publication_delta d
            WHERE d.generation=actual->>'$generation' AND (p_accounts IS NULL OR d.scope='' OR d.scope=ANY(p_accounts))
              AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
              AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc) AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
            LIMIT p_rows-observed_rows+1
        ), fresh AS MATERIALIZED (
            SELECT d.previous_revision,d.revision,d.keys,d.account_revision,d.account_generation
            FROM ONLY kaname_reconcile.binding_registration_delta d WHERE d.generation=actual->>'$generation'
              AND d.previous_revision>=old_revision AND d.revision<=new_revision
            LIMIT greatest(0,p_rows-observed_rows+1-(SELECT count(*) FROM published))
        ), verified AS MATERIALIZED (
            SELECT d.revision,d.event_xid,d.user_id,d.account_id
            FROM ONLY kaname_reconcile.binding_verification_delta d
            WHERE d.generation=actual->>'$generation' AND d.revision>old_revision AND d.revision<=new_revision
              AND d.slot=mod(d.revision,4096)
              AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
              AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc) AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
            LIMIT greatest(0,p_rows-observed_rows+1-(SELECT count(*) FROM published)-(SELECT count(*) FROM fresh))
        ), fresh_accounts AS MATERIALIZED (
            SELECT e.scope,e.revision,e.generation
            FROM (SELECT DISTINCT keys[2] AS account_id FROM fresh WHERE p_accounts IS NULL) d
            CROSS JOIN LATERAL (SELECT scope,revision,generation FROM ONLY kaname.authority_binding_epoch
                               WHERE scope=d.account_id OFFSET 0) e
            LIMIT greatest(0,p_rows-observed_rows+1-(SELECT count(*) FROM published)
                           -(SELECT count(*) FROM fresh)-(SELECT count(*) FROM verified))
        ), root_intervals AS (
            SELECT previous_revision,revision FROM fresh
            UNION ALL SELECT revision-1,revision FROM published WHERE scope=''
            UNION ALL SELECT revision-1,revision FROM verified
        ), ordered AS (
            SELECT r.*,lag(r.revision,1,old_revision) OVER (ORDER BY r.previous_revision) AS predecessor FROM root_intervals r
        ), grouped AS (
            SELECT scope,count(*) AS bumps FROM published WHERE scope<>'' GROUP BY scope
        ), read_publications AS (
            SELECT count(*)::integer AS total,coalesce(bool_and(binding_id<>p_binding
                AND NOT (dependencies ?| CASE WHEN project_scope THEN effective_group_ids ELSE group_ids END)),true) AS disjoint
            FROM published
        ), read_verifications AS (
            SELECT count(*)::integer AS total,
                coalesce(bool_and(NOT (dependencies ?| ARRAY[user_id,account_id])),true)
                AND count(DISTINCT (event_xid,user_id))=count(*) AS disjoint
            FROM verified
        ), read_registrations AS (
            SELECT count(*)::integer AS total,count(e.scope)::integer AS scopes,coalesce(sum(d.account_revision),0) AS account_bumps,
               coalesce(bool_and(NOT (dependencies ?| d.keys)
                  AND (p_accounts IS NOT NULL OR (d.account_revision+coalesce(g.bumps,0),d.account_generation)
                       IS NOT DISTINCT FROM (e.revision,e.generation))),true)
                  AND count(DISTINCT d.keys[2])=count(*) AS disjoint
            FROM fresh d LEFT JOIN fresh_accounts e ON e.scope=d.keys[2]
            LEFT JOIN grouped g ON g.scope=e.scope
        )
        SELECT p.total,(SELECT coalesce(jsonb_object_agg(scope,bumps),'{}'::jsonb) FROM grouped),f.total,f.scopes,f.account_bumps,
            (SELECT coalesce(bool_and(predecessor=previous_revision),true) AND coalesce(max(revision),old_revision)=new_revision FROM ordered),
            p.disjoint AND f.disjoint AND v.disjoint,v.total
        INTO published_count,publication_scopes,registrations,registered_scopes,registration_bumps,covered,disjoint,verified_count
        FROM read_publications p CROSS JOIN read_registrations f CROSS JOIN read_verifications v;
        IF observed_rows+published_count+registrations+registered_scopes+verified_count>p_rows THEN
            RAISE EXCEPTION 'binding publication rebase row budget exceeded' USING ERRCODE='54000';
        END IF;
        IF covered IS DISTINCT FROM true OR disjoint IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        -- The ROOT intervals prove every ROOT increment. Account epoch
        -- arithmetic also proves every non-ROOT increment since the census.
        IF p_accounts IS NULL THEN
            IF (actual->>'$count')::bigint-(p_expected->>'$count')::bigint IS DISTINCT FROM registered_scopes::bigint
               OR (actual->>'$sum')::numeric-(p_expected->>'$sum')::numeric IS DISTINCT FROM
                   (new_revision-old_revision)::numeric+registration_bumps
                   +(SELECT coalesce(sum(value::numeric),0) FROM jsonb_each_text(publication_scopes)) THEN
                RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
            END IF;
        ELSIF EXISTS(SELECT FROM unnest(p_accounts) s WHERE NOT (actual ? s AND p_expected ? s)
            OR (actual->>s)::bigint-(p_expected->>s)::bigint IS DISTINCT FROM coalesce((publication_scopes->>s)::bigint,0)) THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
    END IF;
    used_rows:=observed_rows+published_count+registrations+registered_scopes+verified_count;
    IF verified_count>0 THEN
        -- No lease row lock before the application receipt. That final lock
        -- rechecks both the token and deadline in the effect transaction.
        used_rows:=used_rows+1;
        read_cost:=read_cost+1;
        IF p_reads<read_cost OR p_rows<used_rows THEN
            RAISE EXCEPTION 'binding verification lease budget exceeded' USING ERRCODE='54000';
        END IF;
        IF NOT EXISTS(SELECT FROM ONLY kaname.binding_reconcile_work WHERE binding_id=p_binding
             AND lease_token=p_token AND lease_generation=p_generation AND lease_until>clock_timestamp()
             AND completed<p_generation AND requested>=p_generation AND applied_generation IS DISTINCT FROM p_generation) THEN
            RAISE EXCEPTION 'binding verification lost its lease'
                USING ERRCODE='40001',CONSTRAINT='kaname_binding_verification_lease_v1';
        END IF;
    END IF;
    IF project_scope AND registrations>0 THEN
        used_rows:=used_rows+receipts_rows;
        read_cost:=read_cost+receipts_reads;
        IF p_reads<read_cost OR p_rows<used_rows THEN
            RAISE EXCEPTION 'binding publication follow-on budget exceeded' USING ERRCODE='54000';
        END IF;
        PERFORM kaname.authority_binding_require_follow_on_v1(p_binding,p_generation,p_token);
    END IF;
    -- Move both cursors together. A second, locked check must see the
    -- suffix only, even when the first one covered several publications.
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET epochs=actual,publication_mvcc=observed_mvcc,
        mirror=CASE WHEN mirror IS NULL THEN NULL ELSE mirror||jsonb_build_object(
            'budget_rows',p_rows-used_rows,'budget_reads',p_reads-read_cost) END
    WHERE singleton;
    RETURN QUERY SELECT actual,used_rows,read_cost;
END;
$rebase$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;

-- The local lock keeps all point, mirror, time and ordinary-root guards.
-- Only the final proof for the suffix uses the three journals.
DO $install$
DECLARE
    original text;
    definition text;
BEGIN
    SELECT prosrc INTO STRICT original FROM pg_proc
    WHERE oid='kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer)'::regprocedure;
    definition:=replace(original,$old$              FROM kaname.authority_binding_stage_rebase_account_delta_v1(
                  snapshot->>'binding_id',p_accounts,p_expected,remaining_rows,remaining_reads) d;$old$,$new$              FROM kaname.authority_binding_stage_rebase_publication_v2(
                  snapshot->>'binding_id',p_accounts,p_expected,p_generation,p_token,remaining_rows,remaining_reads) d;$new$);
    definition:=replace(definition,'authority_binding_local_epoch_lock_v2.decision_at','authority_binding_local_epoch_lock_v3.decision_at');
    IF encode(sha256(convert_to(definition,'UTF8')),'hex') IS DISTINCT FROM
        '06368c721eb18ed995372fd3ae33c34b3a08267118d6b32ba158c8dcad77edfe' THEN
        RAISE EXCEPTION 'binding verification local guard changed' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_local_epoch_lock_v3(
        p_accounts text[],p_expected jsonb,p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
        RETURNS TABLE(decision_at timestamptz,logical_rows integer,logical_reads integer,held_epochs jsonb)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',definition);
END;
$install$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;

-- Normalize the function ACL even with inherited grant options on upgrade.
DO $acl$
DECLARE
    target regprocedure;
    grantee name;
BEGIN
    FOREACH target IN ARRAY ARRAY[
        'kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure,
        'kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)'::regprocedure]
    LOOP
        FOR grantee IN SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
            JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=target AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I CASCADE',target,grantee);
        END LOOP;
    END LOOP;
END;
$acl$;

-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $verify$
BEGIN
    IF EXISTS(SELECT FROM (VALUES
        ('kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)',
         '7b5ae9329e901cbb22a8333e3ca0f6ef20010c1224b4275f7c80aede87626d16'),
        ('kaname.authority_binding_stage_mark_publication_v1(text,jsonb,integer,integer)',
         'ecbd890ecf412d554d670bb2aa2e583b9659098cbbf383001927f984385b7677'),
        ('kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer)',
         '8b83269d743b02b473b5e7df4aefe54d1fdbb35bd684f5948ee0c97636ce4daf'),
        ('kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)',
         '14b6802decb6e3b67a7ae12330abade4262d6f348448fb01b2795fe577e17065'),
        ('kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer)',
         '29e59de3690e89153d0126dade9bbb712327a0ca3f5f836d3e3fb559c14dd9e8'),
        ('kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer)',
         '12146a6b9f1fe9d51b3b1aba297b73305409bf4a484756614468312c99452a0b'),
        ('kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)',
         'e2f6166a8538da0fd7eb61dc7fe2c09a8e3b99428c3f53a18dd1083097ce43e2'),
        ('kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)',
         '06368c721eb18ed995372fd3ae33c34b3a08267118d6b32ba158c8dcad77edfe')
    ) AS expected(signature,digest)
    WHERE NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(expected.signature)
        AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v' AND p.prokind='f'
        AND NOT (p.proisstrict OR p.proleakproof) AND p.proparallel='u'
        AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                       WHERE a.grantee NOT IN (0,p.proowner) AND (a.is_grantable OR p.oid IN (
                           'kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure,
                           'kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)'::regprocedure)))
        AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.digest)) THEN
        RAISE EXCEPTION 'binding verification requires the attested stage routines' USING ERRCODE='55000';
    END IF;
    IF NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass
        AND t.tgname='binding_ordinary_root_update' AND t.tgtype=19 AND t.tgenabled='A'
        AND t.tgfoid='kaname._authority_binding_root_update_v1()'::regprocedure
        AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgconstraint=0
        AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL AND t.tgqual IS NULL)
       OR NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_attribute a ON a.attrelid=t.tgrelid
           AND a.attname='revision' AND NOT a.attisdropped
        WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass AND t.tgname='binding_registration_delta'
          AND t.tgtype=17 AND t.tgenabled='O' AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
          AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgattr=a.attnum::text::int2vector
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL AND t.tgqual IS NULL
          AND t.tgfoid='kaname._authority_binding_record_registration_delta_v1()'::regprocedure)
       OR EXISTS(SELECT FROM (VALUES
        ('kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)', 'void', false, 'v',
         'ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d'),
        ('kaname._authority_binding_record_registration_delta_v1()', 'trigger', true, 'v',
         '0c18300faed9584b0d0abf584321d449941126a8f4ba23c8d73e482c9dd30c3c'),
        ('kaname._authority_binding_local_epochs_match_v1(jsonb,text[],jsonb)', 'boolean', false, 's',
         'e082c48f62038e3bcf2bef3481a3047ca8d6c3843c495ed2b5a4aab1232f6707'),
        ('kaname._authority_binding_root_update_v1()', 'trigger', true, 'v',
         'af75ef3f10a02552684ed8265d567dcabb6d7da074429c7907644900a948dc92'),
        ('kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)', 'void', true, 'v',
         'a1604f1bcc618fa2b91161eebe21f88d20574d81f914e3bf1e051770bde548e0'),
        ('kaname._authority_binding_follow_on_commit_v1()', 'trigger', true, 'v',
         'bed53e106758919c9fb29f30768697c3a192f7b464ca70abac35d182a44f36be')
    ) AS helper(signature,result_type,definer,volatility,digest)
    WHERE NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure(helper.signature)
        AND p.proowner=current_user::regrole AND p.prosecdef=helper.definer
        AND p.provolatile=helper.volatility::"char" AND p.prokind='f'
        AND NOT (p.proretset OR p.proisstrict OR p.proleakproof) AND p.proparallel='u'
        AND p.prorettype=to_regtype(helper.result_type) AND p.pronargdefaults=0 AND p.provariadic=0
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
        AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=helper.digest)) THEN
        RAISE EXCEPTION 'binding verification continuation or root guard changed' USING ERRCODE='55000';
    END IF;
END;
$verify$;

DO $epoch$
DECLARE
    item record;
    fn regprocedure;
    source text;
    definition text;
    replacement text;
    edit jsonb;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true
       OR NOT EXISTS(SELECT FROM pg_trigger t
           WHERE t.tgrelid='kaname.users'::regclass AND t.tgname='binding_epoch_update'
             AND t.tgfoid='kaname.authority_binding_epoch_changed()'::regprocedure
             AND t.tgtype=16 AND t.tgenabled='O' AND t.tgnargs=0 AND t.tgattr=''::int2vector
             AND t.tgoldtable='old_epoch_rows' AND t.tgnewtable='new_epoch_rows' AND t.tgqual IS NULL
             AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgconstraint=0) THEN
        RAISE EXCEPTION 'binding verification requires the attested epoch trigger' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1,'authority_binding_epoch_changed()',true,'v',
         '72735b93407019d0de1de3eb333f73ca1f8b196c1c2e4d1e515ed2b13d62cffa',
         '9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2',
         jsonb_build_array(jsonb_build_array($old$  IF NOT kaname._authority_parallel_registration_epoch_v1() THEN
   DECLARE
    root_revision bigint;
    root_generation text;
   BEGIN
    UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=''
    RETURNING revision,generation INTO STRICT root_revision,root_generation;
    IF TG_RELID='kaname.users'::regclass AND TG_NAME='binding_epoch_update'
       AND TG_WHEN='AFTER' AND TG_LEVEL='STATEMENT' AND TG_OP='UPDATE' AND keys=ARRAY['']::text[] THEN
     -- A multi-row command, even with just one matching change, is unknown.
     INSERT INTO kaname_reconcile.binding_verification_delta(slot,generation,revision,event_xid,user_id,account_id)
     SELECT mod(root_revision,4096)::integer,root_generation,root_revision,pg_current_xact_id(),n.id,n.account_id
     FROM old_epoch_rows o JOIN new_epoch_rows n ON n.id=o.id AND n.account_id=o.account_id
     WHERE n.id<>'' AND n.account_id<>'' AND n.invite_status='ACTIVE' AND n.email IS NOT NULL
       AND o.email_verified_at IS NULL AND isfinite(n.email_verified_at)
       AND (to_jsonb(o)-'email_verified_at')=(to_jsonb(n)-'email_verified_at')
       AND NOT EXISTS(SELECT FROM old_epoch_rows OFFSET 1)
       AND NOT EXISTS(SELECT FROM new_epoch_rows OFFSET 1)
     ON CONFLICT(slot) DO UPDATE SET generation=excluded.generation,revision=excluded.revision,
       event_xid=excluded.event_xid,user_id=excluded.user_id,account_id=excluded.account_id;
    END IF;
   END;$old$,$new$  IF NOT kaname._authority_parallel_registration_epoch_v1() THEN
   UPDATE kaname.authority_binding_epoch SET revision=revision+1 WHERE scope='';$new$))),
        (2,'_authority_crud_storage_v3()',true,'s',
         '32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8',
         'b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217',
         $edits$[["72735b93407019d0de1de3eb333f73ca1f8b196c1c2e4d1e515ed2b13d62cffa","9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2"]]$edits$::jsonb),
        (3,'_authority_full_contract_storage_v3()',true,'s',
         '8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f',
         'd934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18',
         $edits$[["32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8","b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217"]]$edits$::jsonb),
        (4,'authority_metadata_service_account_access_label_ready_v1()',true,'s',
         '2b94e1b2c9d42e089c9106c867ff89d7e4d57268b604940856c99d912f2320f4',
         'f8b9d2e5385333b3b51f2c5c2858273f2e4abef47473de7108d715265691f0e6',
         $edits$[["8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f","d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18"],["32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8","b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217"]]$edits$::jsonb),
        (5,'_authority_metadata_user_exports_v1(oid,boolean)',false,'s',
         '47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a',
         'c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b',
         $edits$[["8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f","d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18"]]$edits$::jsonb),
        (6,'authority_metadata_user_install_v1(regrole,regrole,boolean)',false,'v',
         'bd9492ca918e9e00bf79ef8576150ee96776b0c0b42740e6297d77f79d68e78f',
         'dddbb3462043fe00c4ad222bc41bb0cbe62ab7a707be9acd1674dadd6647dce1',
         $edits$[["47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a","c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b"]]$edits$::jsonb)
    ) AS changes(position,signature,definer,volatility,before_digest,after_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO source,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole
          AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof AND p.proparallel='u'
          AND p.prosecdef=item.definer AND p.provolatile::text=item.volatility
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.before_digest THEN
            RAISE EXCEPTION 'binding verification dependency changed: %',item.signature USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            replacement:=replace(replacement,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'binding verification replacement changed: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding verification dependency graph incomplete' USING ERRCODE='55000';
    END IF;
END;
$epoch$;

DROP FUNCTION kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer);
DROP FUNCTION kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer);
DROP TABLE kaname_reconcile.binding_verification_delta;
-- +goose StatementEnd
