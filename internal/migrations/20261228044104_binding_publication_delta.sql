-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- The legacy epochs remain authoritative for all callers. This journal
-- identifies the exact increments caused by a signed stage's derived rows.
-- Each scope has bounded history, with no shared counter or global lock.
CREATE TABLE kaname_reconcile.binding_publication_delta (
    scope text NOT NULL,
    slot integer NOT NULL CHECK(slot BETWEEN 0 AND 4095),
    generation text NOT NULL,
    revision bigint NOT NULL CHECK(revision>0),
    event_xid xid8 NOT NULL,
    binding_id text NOT NULL,
    group_ids text[] NOT NULL,
    effective_group_ids text[] NOT NULL,
    PRIMARY KEY(scope,slot)
);
CREATE INDEX binding_publication_delta_xid ON kaname_reconcile.binding_publication_delta(event_xid);
REVOKE ALL ON TABLE kaname_reconcile.binding_publication_delta FROM PUBLIC;

-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='kaname_reconcile.binding_publication_delta'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.binding_publication_delta FROM %I CASCADE',grantee);
    END LOOP;
END;
$acl$;

-- This private helper is called immediately after the legacy epoch update,
-- using the same trigger's actual transition rows and bumped scope list.
CREATE FUNCTION kaname._authority_binding_record_publication_delta_v1(p_table text,p_scopes text[],p_old jsonb,p_new jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $record$
DECLARE
    proof jsonb;
    program jsonb;
    binding text;
    touched jsonb:=p_old||p_new;
    group_ids text[];
    effective_group_ids text[];
BEGIN
    IF pg_trigger_depth()<1 OR p_table NOT IN ('access_binding_target_members','access_binding_emitted_tuples')
       OR coalesce(cardinality(p_scopes),0)=0 OR (jsonb_array_length(touched) NOT BETWEEN 1 AND 100000) THEN
        RETURN;
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'typed' OR proof->>'writer_contract' IS DISTINCT FROM '1' THEN
        RETURN;
    END IF;
    program:=kaname._authority_sequence_store_v3();
    binding:=program#>>'{frozen,binding}';
    IF program#>>'{frozen,kind}' IS DISTINCT FROM 'binding.stage' OR coalesce(binding,'')=''
       OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array'
       OR proof->>'decision_at' IS NULL
       OR (program->>'decision_at')::timestamptz IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR EXISTS(SELECT FROM jsonb_array_elements(touched) r WHERE r->>'binding_id' IS DISTINCT FROM binding) THEN
        RETURN;
    END IF;
    SELECT coalesce(array_agg(DISTINCT g.id COLLATE "C"),ARRAY[]::text[]),
           coalesce(array_agg(DISTINCT g.id COLLATE "C") FILTER (WHERE g.effective),ARRAY[]::text[])
    INTO group_ids,effective_group_ids FROM (
        SELECT r->>'object_id' AS id,r->>'verification_status' IS DISTINCT FROM 'REJECTED' AS effective
        FROM jsonb_array_elements(touched) r WHERE p_table='access_binding_target_members' AND r->>'object_type'='iam.group'
        UNION ALL
        SELECT r->>'member_object_id',true FROM jsonb_array_elements(touched) r
        WHERE p_table='access_binding_emitted_tuples' AND r->>'member_object_type'='iam.group'
        UNION ALL
        SELECT substr(r->>'object',11),true FROM jsonb_array_elements(touched) r
        WHERE p_table='access_binding_emitted_tuples' AND r->>'object' LIKE 'iam_group:%'
    ) g;
    IF cardinality(group_ids)>4096 OR EXISTS(SELECT FROM unnest(group_ids) g WHERE coalesce(g,'')='') THEN
        RETURN;
    END IF;
    INSERT INTO kaname_reconcile.binding_publication_delta(scope,slot,generation,revision,event_xid,binding_id,group_ids,effective_group_ids)
    SELECT e.scope,mod(e.revision,4096)::integer,root.generation,e.revision,pg_current_xact_id(),binding,group_ids,effective_group_ids
    FROM ONLY kaname.authority_binding_epoch e CROSS JOIN ONLY kaname.authority_binding_epoch root
    WHERE e.scope=ANY(p_scopes) AND root.scope=''
    ON CONFLICT(scope,slot) DO UPDATE SET generation=excluded.generation,revision=excluded.revision,
        event_xid=excluded.event_xid,binding_id=excluded.binding_id,group_ids=excluded.group_ids,
        effective_group_ids=excluded.effective_group_ids;
END;
$record$;
REVOKE ALL ON FUNCTION kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb) FROM PUBLIC;
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid='kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)'::regprocedure
        AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb) FROM %I CASCADE',grantee);
    END LOOP;
END;
$acl$;

CREATE FUNCTION kaname.authority_binding_stage_mark_publication_v1(p_binding text,p_epochs jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $mark$
DECLARE
    invoker oid;
    read_cost constant integer:=3;
BEGIN
    IF current_setting('transaction_isolation')<>'repeatable read'
       OR p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN read_cost AND 4096 THEN
        RAISE EXCEPTION 'invalid binding publication capture budget or transaction' USING ERRCODE='54000';
    END IF;
    SELECT oid INTO STRICT invoker FROM pg_roles WHERE rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
    IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','EXECUTE')
       OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=to_regclass('pg_temp.kaname_binding_sequence_snapshot')
                    AND c.relowner=current_user::regrole AND c.relpersistence='t' AND c.relkind='r'
                    AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner)
                    AND NOT EXISTS(SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) a
                                   WHERE col.attrelid=c.oid AND a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'binding publication capture requires its owner snapshot' USING ERRCODE='42501';
    END IF;
    ALTER TABLE pg_temp.kaname_binding_sequence_snapshot ADD COLUMN publication_mvcc pg_snapshot;
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET publication_mvcc=pg_current_snapshot(),
        mirror=CASE WHEN mirror IS NULL THEN NULL ELSE mirror||jsonb_build_object('budget_rows',p_rows-1,'budget_reads',p_reads-read_cost) END
    WHERE singleton AND binding_id=p_binding AND epochs=p_epochs AND invoker_oid=invoker AND NOT consumed
      AND stage_xid=pg_current_xact_id()::text AND backend=pg_backend_pid();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding publication capture does not match its compiler' USING ERRCODE='42501';
    END IF;
    RETURN QUERY SELECT 1,read_cost;
END;
$mark$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_mark_publication_v1(text,jsonb,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose StatementBegin
-- Classify one exact, committed vector observed in READ COMMITTED. The
-- original signed epoch lock still checks it after taking its usual locks.
-- A direct project is already global before group-scope discovery. Foreign
-- REJECTED members are filtered out of its binding-local diff; usable group
-- members and ledger dependencies still require a new census when changed.
CREATE FUNCTION kaname.authority_binding_stage_rebase_publication_v1(p_binding text,p_accounts text[],p_expected jsonb,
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
    history_reads constant integer:=5;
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
           WHERE c.oid IN ('kaname_reconcile.binding_publication_delta'::regclass,'kaname_reconcile.binding_registration_delta'::regclass)
           AND c.relowner=current_user::regrole AND n.nspowner=c.relowner
           AND c.relkind='r' AND c.relpersistence='p'
           AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
           AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
           AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
           AND NOT EXISTS(SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) a
                          WHERE col.attrelid=c.oid AND a.grantee<>c.relowner))<>2 THEN
            RAISE EXCEPTION 'binding publication history is untrusted' USING ERRCODE='42501';
        END IF;
        WITH published AS MATERIALIZED (
            SELECT d.scope,d.revision,d.binding_id,d.group_ids,d.effective_group_ids
            FROM ONLY kaname_reconcile.binding_publication_delta d
            WHERE d.generation=actual->>'$generation' AND (p_accounts IS NULL OR d.scope='' OR d.scope=ANY(p_accounts))
              AND d.event_xid>=pg_snapshot_xmin(held_mvcc) AND d.event_xid<pg_snapshot_xmax(observed_mvcc)
              AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid
              AND NOT pg_visible_in_snapshot(d.event_xid,held_mvcc) AND pg_visible_in_snapshot(d.event_xid,observed_mvcc)
            ORDER BY d.event_xid,d.scope,d.revision LIMIT p_rows-observed_rows+1
        ), fresh AS MATERIALIZED (
            SELECT d.previous_revision,d.revision,d.keys,d.account_revision,d.account_generation
            FROM ONLY kaname_reconcile.binding_registration_delta d WHERE d.generation=actual->>'$generation'
              AND d.previous_revision>=old_revision AND d.revision<=new_revision
            ORDER BY d.previous_revision LIMIT p_rows-observed_rows+1
        ), root_intervals AS (
            SELECT previous_revision,revision FROM fresh
            UNION ALL SELECT revision-1,revision FROM published WHERE scope=''
        ), ordered AS (
            SELECT r.*,lag(r.revision,1,old_revision) OVER (ORDER BY r.previous_revision) AS predecessor FROM root_intervals r
        ), grouped AS (
            SELECT scope,count(*) AS bumps FROM published WHERE scope<>'' GROUP BY scope
        ), read_publications AS (
            SELECT count(*)::integer AS total,coalesce(bool_and(binding_id<>p_binding
                AND NOT (dependencies ?| CASE WHEN project_scope THEN effective_group_ids ELSE group_ids END)),true) AS disjoint
            FROM published
        ), read_registrations AS (
            SELECT count(*)::integer AS total,count(e.scope)::integer AS scopes,coalesce(sum(d.account_revision),0) AS account_bumps,
               coalesce(bool_and(NOT (dependencies ?| d.keys)
                  AND (p_accounts IS NOT NULL OR (d.account_revision+coalesce(g.bumps,0),d.account_generation)
                       IS NOT DISTINCT FROM (e.revision,e.generation))),true)
                  AND count(DISTINCT d.keys[2])=count(*) AS disjoint
            FROM fresh d LEFT JOIN ONLY kaname.authority_binding_epoch e ON p_accounts IS NULL AND e.scope=d.keys[2]
            LEFT JOIN grouped g ON g.scope=e.scope
        )
        SELECT p.total,(SELECT coalesce(jsonb_object_agg(scope,bumps),'{}'::jsonb) FROM grouped),f.total,f.scopes,f.account_bumps,
            (SELECT coalesce(bool_and(predecessor=previous_revision),true) AND coalesce(max(revision),old_revision)=new_revision FROM ordered),
            p.disjoint AND f.disjoint
        INTO published_count,publication_scopes,registrations,registered_scopes,registration_bumps,covered,disjoint
        FROM read_publications p CROSS JOIN read_registrations f;
        IF observed_rows+published_count+registrations+registered_scopes>p_rows THEN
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
    used_rows:=observed_rows+published_count+registrations+registered_scopes;
    IF project_scope AND registrations>0 THEN
        used_rows:=used_rows+receipts_rows;
        read_cost:=read_cost+receipts_reads;
        IF p_reads<read_cost OR p_rows<used_rows THEN
            RAISE EXCEPTION 'binding publication follow-on budget exceeded' USING ERRCODE='54000';
        END IF;
        PERFORM kaname.authority_binding_require_follow_on_v1(p_binding,p_generation,p_token);
    END IF;
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET epochs=actual,
        mirror=CASE WHEN mirror IS NULL THEN NULL ELSE mirror||jsonb_build_object(
            'budget_rows',p_rows-used_rows,'budget_reads',p_reads-read_cost) END
    WHERE singleton;
    RETURN QUERY SELECT actual,used_rows,read_cost;
END;
$rebase$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose StatementBegin
DO $publication_attestation$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    source text;
    replacement text;
    definition text;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding publication delta requires the attested predecessor closure' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1, 'authority_binding_epoch_changed()',
         'b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29',
         '9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2',
         $edits$[["resource_roles text[];","resource_roles text[];publication_old jsonb:='[]'::jsonb;publication_new jsonb:='[]'::jsonb;"],[" RETURN NULL;\nEND "," IF TG_TABLE_NAME IN ('access_binding_target_members','access_binding_emitted_tuples') AND TG_OP IN ('INSERT','UPDATE','DELETE')\n    AND to_regclass('pg_temp.kaname_binding_sequence_snapshot') IS NOT NULL THEN\n  IF TG_OP<>'INSERT' THEN SELECT coalesce(jsonb_agg(to_jsonb(o)),'[]'::jsonb) INTO publication_old FROM old_epoch_rows o;END IF;\n  IF TG_OP<>'DELETE' THEN SELECT coalesce(jsonb_agg(to_jsonb(n)),'[]'::jsonb) INTO publication_new FROM new_epoch_rows n;END IF;\n  PERFORM kaname._authority_binding_record_publication_delta_v1(TG_TABLE_NAME,keys,publication_old,publication_new);\n END IF;\n RETURN NULL;\nEND "]]$edits$::jsonb),
        (2, '_authority_crud_storage_v3()',
         '7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04',
         'd19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9',
         $edits$[["b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29","9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2"]]$edits$::jsonb),
        (3, '_authority_full_contract_storage_v3()',
         '1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824',
         '456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e',
         $edits$[["7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04","d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9"]]$edits$::jsonb),
        (4, '_authority_metadata_user_exports_v1(oid,boolean)',
         'c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d',
         'a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c',
         $edits$[["1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824","456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e"]]$edits$::jsonb),
        (5, 'authority_metadata_service_account_access_label_ready_v1()',
         '9db4cc86024ad56b47eec9ec8e76ae9519e161b1b2f2261545b7414db58dd8d6',
         'a9fc783c6119d82ae5205c98999511b408d2267858142968fbbe63d362f8bb6c',
         $edits$[["7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04","d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9"],["1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824","456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e"]]$edits$::jsonb),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '03f4ba68c7bf20ac541b9f96bf169a4dddd992453876185da144a9185dc458f9',
         '32d9d70f4b543648a392d925c5189df6b74bd3bf4b65386a22e40d1eb3cfafe3',
         $edits$[["c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d","a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c"]]$edits$::jsonb)
    ) AS changes(position,signature,before_digest,after_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
            FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.before_digest THEN
            RAISE EXCEPTION 'binding publication delta dependency changed: %',fn USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF length(edit->>0)=0 OR strpos(replacement,edit->>0)=0 THEN
                RAISE EXCEPTION 'binding publication delta dependency edit missing: %',fn USING ERRCODE='55000';
            END IF;
            replacement:=replace(replacement,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'binding publication delta replacement changed: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding publication delta requires the attested resulting closure' USING ERRCODE='55000';
    END IF;
END;
$publication_attestation$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $publication_attestation$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    source text;
    replacement text;
    definition text;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding publication delta requires the attested predecessor closure' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1, 'authority_binding_epoch_changed()',
         '9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2',
         'b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29',
         $edits$[[" IF TG_TABLE_NAME IN ('access_binding_target_members','access_binding_emitted_tuples') AND TG_OP IN ('INSERT','UPDATE','DELETE')\n    AND to_regclass('pg_temp.kaname_binding_sequence_snapshot') IS NOT NULL THEN\n  IF TG_OP<>'INSERT' THEN SELECT coalesce(jsonb_agg(to_jsonb(o)),'[]'::jsonb) INTO publication_old FROM old_epoch_rows o;END IF;\n  IF TG_OP<>'DELETE' THEN SELECT coalesce(jsonb_agg(to_jsonb(n)),'[]'::jsonb) INTO publication_new FROM new_epoch_rows n;END IF;\n  PERFORM kaname._authority_binding_record_publication_delta_v1(TG_TABLE_NAME,keys,publication_old,publication_new);\n END IF;\n RETURN NULL;\nEND "," RETURN NULL;\nEND "],["resource_roles text[];publication_old jsonb:='[]'::jsonb;publication_new jsonb:='[]'::jsonb;","resource_roles text[];"]]$edits$::jsonb),
        (2, '_authority_crud_storage_v3()',
         'd19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9',
         '7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04',
         $edits$[["9abd974112bb34fab6eef25e957ed6cb307e80c7815d4c972bc80242892cf2b2","b42bb4ce0973ff35afd604b4e84c574bc5974f869876f9d285de2dc360ad1d29"]]$edits$::jsonb),
        (3, '_authority_full_contract_storage_v3()',
         '456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e',
         '1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824',
         $edits$[["d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9","7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04"]]$edits$::jsonb),
        (4, '_authority_metadata_user_exports_v1(oid,boolean)',
         'a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c',
         'c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d',
         $edits$[["456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e","1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824"]]$edits$::jsonb),
        (5, 'authority_metadata_service_account_access_label_ready_v1()',
         'a9fc783c6119d82ae5205c98999511b408d2267858142968fbbe63d362f8bb6c',
         '9db4cc86024ad56b47eec9ec8e76ae9519e161b1b2f2261545b7414db58dd8d6',
         $edits$[["456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e","1292cf50407137532030c5e266405766707aa3805596e51997fa9f93bf760824"],["d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9","7938b8345afe345d925c45a51a04d94107e73befb9ef748902d3600226fc2c04"]]$edits$::jsonb),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '32d9d70f4b543648a392d925c5189df6b74bd3bf4b65386a22e40d1eb3cfafe3',
         '03f4ba68c7bf20ac541b9f96bf169a4dddd992453876185da144a9185dc458f9',
         $edits$[["a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c","c0727d78cc2c3335d83af1ecb97b5f68b526154bf211991d90ac101a767b899d"]]$edits$::jsonb)
    ) AS changes(position,signature,before_digest,after_digest,edits) ORDER BY position
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
            FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.before_digest THEN
            RAISE EXCEPTION 'binding publication delta dependency changed: %',fn USING ERRCODE='55000';
        END IF;
        replacement:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF length(edit->>0)=0 OR strpos(replacement,edit->>0)=0 THEN
                RAISE EXCEPTION 'binding publication delta dependency edit missing: %',fn USING ERRCODE='55000';
            END IF;
            replacement:=replace(replacement,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'binding publication delta replacement changed: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding publication delta requires the attested resulting closure' USING ERRCODE='55000';
    END IF;
END;
$publication_attestation$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_binding_stage_rebase_publication_v1(text,text[],jsonb,bigint,uuid,integer,integer);
DROP FUNCTION kaname.authority_binding_stage_mark_publication_v1(text,jsonb,integer,integer);
DROP FUNCTION kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb);
DROP TABLE kaname_reconcile.binding_publication_delta;
