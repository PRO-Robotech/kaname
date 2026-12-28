-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md (П2, П3, S10–S12)
-- Повторная проверка отклонённых координат проекта после подтверждения
-- адреса или активации приглашения. Сохранены полная перепись и право
-- прежних исполнителей вызвать исходные версии на том же наборе таблиц.

-- +goose Up
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);

-- +goose StatementBegin
-- Keep both exact predecessors callable during the rollout. No writes to
-- existing receipts or journal tables.
DO $predecessors$
DECLARE
    expected record;
BEGIN
    FOR expected IN SELECT * FROM (VALUES
        ('kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)',
            '7b5ae9329e901cbb22a8333e3ca0f6ef20010c1224b4275f7c80aede87626d16'),
        ('kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)',
            '5e28bd4fbef99be5cae649dfa6664199e672e3cf5edbca799f6b4ffba6ab777f')
    ) AS expected_routines(signature,body)
    LOOP
        IF NOT EXISTS (
            SELECT FROM pg_catalog.pg_proc p
            WHERE p.oid=pg_catalog.to_regprocedure(expected.signature) AND p.proowner=current_user::regrole
              AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
              AND p.prokind='f' AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
              AND p.proretset AND NOT (p.proisstrict OR p.proleakproof)
              AND p.prorettype='record'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
              AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
              AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.body
              AND EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                         WHERE a.grantee=0 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
              AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                             WHERE a.grantee<>p.proowner AND a.is_grantable)
        ) THEN
            RAISE EXCEPTION 'unexpected project projection predecessor' USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$predecessors$;

CREATE FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v2(
    p_input jsonb,p_accounts text[],p_epochs jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(logical_rows integer,logical_reads integer,delta_ready boolean,projection_ready boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE
    previous record;
    binding_id text:=p_input->>'binding';
    binding_row jsonb;
    role_row jsonb;
    project_row jsonb;
    subjects jsonb;
    selectors jsonb;
    source_count integer;
    state_count integer;
    coordinate_count integer;
    source_index jsonb;
    certificate_index jsonb;
    catalog jsonb;
    coordinates jsonb;
    witness jsonb;
BEGIN
    -- This must be the exact input accepted by the existing RR compiler.
    SELECT * INTO STRICT previous FROM kaname.authority_binding_stage_capture_scoped_delta_v1(
        p_input,p_accounts,p_epochs,p_rows,p_reads);
    logical_rows:=previous.logical_rows;
    logical_reads:=previous.logical_reads;
    delta_ready:=previous.delta_ready;
    projection_ready:=false;
    IF NOT delta_ready OR p_accounts IS NOT NULL OR logical_reads>=p_reads THEN
        RETURN NEXT;
        RETURN;
    END IF;

    source_count:=jsonb_array_length(p_input->'sources');
    coordinate_count:=jsonb_array_length(p_input->'coordinates');
    IF source_count+coordinate_count+1>p_rows-logical_rows THEN
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT coalesce(sum(jsonb_array_length(s->'states')),0)::integer INTO state_count
    FROM jsonb_array_elements(p_input->'sources') s;
    logical_rows:=logical_rows+source_count;
    IF state_count+coordinate_count+1>p_rows-logical_rows THEN
        RETURN NEXT;
        RETURN;
    END IF;
    logical_rows:=logical_rows+state_count+coordinate_count;
    source_index:=kaname._authority_resource_capture_index_v2(p_input->'sources',state_count);

    binding_row:=source_index->(jsonb_build_array(8,'binding',binding_id,'')::text)->'states'->0->2;
    IF binding_row->>'scope' IS DISTINCT FROM '3'
       OR binding_row->>'resource_type' IS DISTINCT FROM 'project'
       OR binding_row->>'status' IS DISTINCT FROM 'ACTIVE'
       OR binding_row->>'subject_type' IS DISTINCT FROM 'user'
       OR coalesce(binding_row->>'subject_id','')=''
       OR binding_row->>'delegation_id' IS NOT NULL
       OR binding_row->'target' IS DISTINCT FROM '{"allInScope":true}'::jsonb THEN
        RETURN NEXT;
        RETURN;
    END IF;
    role_row:=source_index->(jsonb_build_array(12,'role',binding_row->>'role_id','')::text)->'states'->0->2;
    project_row:=source_index->(jsonb_build_array(1,'project',binding_row->>'resource_id','')::text)->'states'->0->2;
    subjects:=source_index->(jsonb_build_array(9,'binding',binding_id,'')::text)->'states';
    selectors:=source_index->(jsonb_build_array(13,'role',binding_row->>'role_id','')::text)->'states';
    IF role_row->>'live' IS DISTINCT FROM 'true' OR coalesce(project_row->>'account_id','')=''
       OR jsonb_typeof(subjects) IS DISTINCT FROM 'array' OR jsonb_array_length(subjects)>1
       OR (jsonb_array_length(subjects)=1 AND (subjects#>>'{0,2,subject_type}',subjects#>>'{0,2,subject_id}')
           IS DISTINCT FROM ('user'::text,binding_row->>'subject_id'))
       OR jsonb_typeof(selectors) IS DISTINCT FROM 'array'
       OR EXISTS(SELECT FROM jsonb_array_elements(selectors) s
                 WHERE s#>>'{2,arm}' IS DISTINCT FROM 'anchor' OR s#>>'{2,container_type}' IS NOT NULL)
       OR EXISTS(SELECT FROM jsonb_array_elements(role_row->'rules') r
                 WHERE coalesce(nullif(r->'children','null'::jsonb),'[]'::jsonb)<>'[]'::jsonb) THEN
        RETURN NEXT;
        RETURN;
    END IF;

    -- Keep the old dependency set intact. An ID used outside its single
    -- rejected IAM coordinate cannot serve as a substitute for independence.
    WITH sources AS MATERIALIZED (
        SELECT s.value#>>'{source,kind}' AS kind,s.value#>>'{source,type}' AS typ,
               s.value#>>'{source,id}' AS id,s.value->'states' AS states
        FROM jsonb_each(source_index) s
    ), proposed AS MATERIALIZED (
        SELECT c->>'type' AS typ,c->>'id' AS id,c->'desired' AS desired,c->'commands' AS commands
        FROM jsonb_array_elements(p_input->'coordinates') c
    ), hard_ids AS (
        SELECT unnest(ARRAY[binding_id,binding_row->>'role_id',binding_row->>'resource_id',
                            binding_row->>'subject_id',binding_row->>'granted_by_user_id',
                            project_row->>'account_id',role_row->>'account_id',role_row->>'project_id']) AS id
        UNION ALL
        SELECT s.id FROM sources s
        WHERE (s.kind,s.typ) NOT IN (('30','iam.user'),('31','iam.user'),('30','iam.account'))
        UNION ALL
        SELECT state#>>'{2,parent_id}'
        FROM sources s CROSS JOIN LATERAL jsonb_array_elements(s.states) state
        WHERE s.kind='3'
        UNION ALL
        SELECT state#>>'{2,parent_account_id}'
        FROM sources s CROSS JOIN LATERAL jsonb_array_elements(s.states) state
        WHERE s.kind='2'
        UNION ALL
        SELECT state#>>'{2,created_by_id}'
        FROM sources s CROSS JOIN LATERAL jsonb_array_elements(s.states) state
        WHERE (s.kind='2' OR (s.kind='30' AND s.typ='iam.serviceAccount'))
          AND state#>>'{2,created_by_type}'='user'
        UNION ALL
        SELECT state#>>'{2,object_id}'
        FROM sources s CROSS JOIN LATERAL jsonb_array_elements(s.states) state
        WHERE s.kind='10' AND s.id=binding_id
          AND state#>>'{2,verification_status}' IS DISTINCT FROM 'REJECTED'
        UNION ALL
        SELECT state#>>'{2,member_object_id}'
        FROM sources s CROSS JOIN LATERAL jsonb_array_elements(s.states) state
        WHERE s.kind='11' AND s.id=binding_id
        UNION ALL
        SELECT split_part(split_part(reference.fga_id,':',2),'#',1)
        FROM sources s CROSS JOIN LATERAL jsonb_array_elements(s.states) state
        CROSS JOIN LATERAL (VALUES (state#>>'{2,fga_user}'),(state#>>'{2,object}')) reference(fga_id)
        WHERE s.kind='11' AND s.id=binding_id
          AND split_part(reference.fga_id,':',1) IN ('user','iam_user','account')
    ), eligible AS MATERIALIZED (
        SELECT c.* FROM proposed c
        WHERE c.typ IN ('iam.account','iam.user')
          AND NOT EXISTS(SELECT FROM hard_ids h WHERE h.id=c.id)
          AND NOT EXISTS(SELECT FROM proposed other WHERE other.id=c.id AND other.typ<>c.typ)
          AND NOT EXISTS(SELECT FROM sources other WHERE other.id=c.id AND other.typ<>c.typ)
          AND NOT EXISTS(SELECT FROM jsonb_array_elements(c.desired) d
                         WHERE d->>'Derivation' IS DISTINCT FROM 'ordinary'
                            OR d->>'Status' IS DISTINCT FROM 'REJECTED'
                            OR coalesce(nullif(d->'Tuples','null'::jsonb),'[]'::jsonb)<>'[]'::jsonb)
          AND NOT EXISTS(SELECT FROM jsonb_array_elements(c.commands) command
                         WHERE command->>'Kind' NOT IN ('members','member_delete','audit'))
    ), projected AS MATERIALIZED (
        SELECT e.*,kaname._authority_resource_projection_v2(source_index,e.typ,e.id) AS graph
        FROM eligible e
    )
    SELECT jsonb_object_agg(jsonb_build_array(c.typ,c.id)::text,
               jsonb_build_object('graph',c.graph,'desired',c.desired,'memberships',
                   coalesce((SELECT jsonb_agg(s.value->2 ORDER BY (s.value#>>'{2,id}') COLLATE "C")
                             FROM jsonb_array_elements(source_index->(jsonb_build_array(31,'iam.user',c.id,'')::text)->'states') s),
                            '[]'::jsonb)))
    INTO coordinates
    FROM projected c
    WHERE c.graph->>'current_project'='' AND NOT (c.graph->'accounts' ? (project_row->>'account_id'))
      AND (c.typ='iam.account' OR c.graph->>'present'='true');
    IF coordinates IS NULL THEN
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT jsonb_object_agg(s.key,s.value) INTO certificate_index
    FROM jsonb_each(source_index) s
    WHERE s.key IN (jsonb_build_array(8,'binding',binding_id,'')::text,
                    jsonb_build_array(9,'binding',binding_id,'')::text,
                    jsonb_build_array(12,'role',binding_row->>'role_id','')::text,
                    jsonb_build_array(13,'role',binding_row->>'role_id','')::text);
    -- The full compiler checked this singleton and its catalog in this RR.
    SELECT convert_from(b.catalog_json,'UTF8')::jsonb INTO STRICT catalog
    FROM ONLY kaname.authority_bundle_handoff b WHERE b.singleton;
    logical_rows:=logical_rows+1;
    logical_reads:=logical_reads+1;
    witness:=jsonb_build_object('coordinates',coordinates,'index',certificate_index,'catalog',catalog);
    IF octet_length(witness::text)<=67108864 THEN
        ALTER TABLE pg_temp.kaname_binding_sequence_snapshot ADD COLUMN confirmation_projection jsonb;
        UPDATE ONLY pg_temp.kaname_binding_sequence_snapshot SET confirmation_projection=witness WHERE singleton;
        projection_ready:=true;
    END IF;
    RETURN NEXT;
END;
$capture$;

-- The v5 reader calls this only after authenticating the owner snapshot,
-- checking the entire interval, and excluding every other dependency match.
-- Its NOWAIT relation locks precede these point reads.
CREATE FUNCTION kaname._authority_binding_confirm_projection_v1(
    p_binding text,p_changes jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $confirm$
DECLARE
    storage oid;
    witness jsonb;
    dependencies jsonb;
    change jsonb;
    event_kind text;
    event_user text;
    event_home text;
    event_member text;
    event_xid text;
    origin text;
    seen_users jsonb:='{}'::jsonb;
    confirmed_homes jsonb:='{}'::jsonb;
    coord record;
    held jsonb;
    prior_graph jsonb;
    prior_user jsonb;
    current_user_row jsonb;
    current_graph jsonb;
    old_memberships jsonb;
    new_memberships jsonb;
    member_states jsonb;
    object_state jsonb;
    object_states jsonb;
    object_source jsonb;
    member_source jsonb;
    current_index jsonb;
    certificate jsonb;
    key text;
    member_count integer;
    verified_email boolean;
    invite_fields constant text[]:=ARRAY['email_verified_at','invite_status','external_id',
                                         'admission_carrier','expected_login_kind'];
BEGIN
    IF p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'binding confirmation projection budget exceeded' USING ERRCODE='54000';
    END IF;
    IF current_setting('transaction_isolation')<>'read committed' OR coalesce(p_binding,'')=''
       OR jsonb_typeof(p_changes) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
            DETAIL='binding confirmation projection is unavailable';
    END IF;
    IF jsonb_array_length(p_changes)=0 THEN
        RETURN QUERY SELECT 0,0;
        RETURN;
    END IF;
    -- One owning relation, two required attributes, and the snapshot row.
    logical_rows:=4;
    logical_reads:=2;
    IF p_rows<logical_rows+jsonb_array_length(p_changes) OR p_reads<logical_reads THEN
        RAISE EXCEPTION 'binding confirmation projection budget exceeded' USING ERRCODE='54000';
    END IF;
    storage:=to_regclass('pg_temp.kaname_binding_sequence_snapshot');
    IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage
          AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole
          AND c.relkind='r' AND c.relpersistence='t'
          AND (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=c.oid AND NOT a.attisdropped
               AND a.atttypid='jsonb'::regtype AND a.attname IN ('confirmation_projection','delta_keys'))=2) THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
            DETAIL='binding confirmation projection is unavailable';
    END IF;
    SELECT s.confirmation_projection,s.delta_keys INTO witness,dependencies
    FROM ONLY pg_temp.kaname_binding_sequence_snapshot s
    WHERE s.singleton AND s.binding_id=p_binding AND s.backend=pg_backend_pid() AND s.accounts IS NULL AND NOT s.consumed;
    IF jsonb_typeof(witness) IS DISTINCT FROM 'object' OR jsonb_typeof(dependencies) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
            DETAIL='binding confirmation projection is unavailable';
    END IF;

    FOR change IN SELECT value FROM jsonb_array_elements(p_changes) LOOP
        logical_rows:=logical_rows+1;
        IF logical_rows>p_rows THEN
            RAISE EXCEPTION 'binding confirmation projection row budget exceeded' USING ERRCODE='54000';
        END IF;
        event_kind:=change->>'kind';
        event_user:=change->>'user_id';
        event_home:=change->>'account_id';
        event_member:=change->>'membership_id';
        event_xid:=change->>'event_xid';
        IF jsonb_typeof(change) IS DISTINCT FROM 'object'
           OR NOT (change ?& ARRAY['kind','user_id','account_id','membership_id','event_xid'])
           OR change-ARRAY['kind','user_id','account_id','membership_id','event_xid']<>'{}'::jsonb
           OR coalesce(event_kind,'') NOT IN ('invite','verify')
           OR jsonb_typeof(change->'user_id') IS DISTINCT FROM 'string' OR event_user=''
           OR jsonb_typeof(change->'account_id') IS DISTINCT FROM 'string' OR event_home=''
           OR jsonb_typeof(change->'event_xid') IS DISTINCT FROM 'string'
           OR event_xid !~ '^[1-9][0-9]{0,19}$'
           OR (length(event_xid)=20 AND event_xid COLLATE "C">'18446744073709551615')
           OR event_user=event_home OR seen_users ? event_user
           OR (event_kind='verify' AND event_member IS NOT NULL)
           OR (event_kind='invite' AND (jsonb_typeof(change->'membership_id') IS DISTINCT FROM 'string'
                OR coalesce(event_member,'')='' OR event_member IN (event_user,event_home)
                OR dependencies ? event_member))
           OR NOT (dependencies ?| ARRAY[event_user,event_home]) THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                DETAIL='binding confirmation projection is unproven';
        END IF;
        seen_users:=seen_users||jsonb_build_object(event_user,true);
        origin:=mod(event_xid::numeric,4294967296)::text;

        FOR coord IN
            SELECT v.typ,v.id FROM (VALUES ('iam.account'::text,event_home),('iam.user'::text,event_user)) v(typ,id)
            WHERE dependencies ? v.id
        LOOP
            IF coord.typ='iam.account' AND confirmed_homes ? coord.id THEN CONTINUE; END IF;
            held:=witness->'coordinates'->(jsonb_build_array(coord.typ,coord.id)::text);
            IF jsonb_typeof(held) IS DISTINCT FROM 'object' THEN
                RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                    DETAIL='binding confirmation intersects a required coordinate';
            END IF;
            prior_graph:=held->'graph';
            logical_reads:=logical_reads+1;
            IF logical_reads>p_reads THEN
                RAISE EXCEPTION 'binding confirmation projection read budget exceeded' USING ERRCODE='54000';
            END IF;

            IF coord.typ='iam.account' THEN
                SELECT jsonb_build_array(a.xmin::text,a.ctid::text,to_jsonb(a)) INTO object_state
                FROM ONLY kaname.accounts a WHERE a.id=coord.id;
                logical_rows:=logical_rows+CASE WHEN FOUND THEN 1 ELSE 0 END;
            ELSE
                SELECT jsonb_build_array(u.xmin::text,u.ctid::text,to_jsonb(u)),
                       u.email IS NOT NULL AND isfinite(u.email_verified_at)
                INTO object_state,verified_email FROM ONLY kaname.users u WHERE u.id=coord.id;
                logical_rows:=logical_rows+CASE WHEN FOUND THEN 1 ELSE 0 END;
            END IF;
            IF logical_rows>p_rows THEN
                RAISE EXCEPTION 'binding confirmation projection row budget exceeded' USING ERRCODE='54000';
            END IF;
            object_states:=CASE WHEN object_state IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(object_state) END;
            object_source:=jsonb_build_object('kind',30,'type',coord.typ,'id',coord.id,'projection','');
            key:=jsonb_build_array(30,coord.typ,coord.id,'')::text;
            current_index:=(witness->'index')||jsonb_build_object(key,jsonb_build_object(
                'source',object_source,'states',object_states));

            IF coord.typ='iam.user' THEN
                prior_user:=prior_graph->'projection';
                current_user_row:=object_state->2;
                IF object_state->>0 IS DISTINCT FROM origin OR verified_email IS DISTINCT FROM true
                   OR (prior_user->>'id',prior_user->>'account_id') IS DISTINCT FROM (event_user,event_home)
                   OR (current_user_row->>'id',current_user_row->>'account_id') IS DISTINCT FROM (event_user,event_home)
                   OR prior_user->>'email_verified_at' IS NOT NULL
                   OR current_user_row->>'invite_status' IS DISTINCT FROM 'ACTIVE' THEN
                    RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                        DETAIL='binding confirmation user transition is unproven';
                END IF;
                IF event_kind='invite' THEN
                    IF prior_user->>'invite_status' IS DISTINCT FROM 'PENDING'
                       OR prior_user->>'external_id' IS DISTINCT FROM ''
                       OR prior_user->>'admission_carrier' IS DISTINCT FROM ''
                       OR prior_user->>'expected_login_kind' IS NOT NULL
                       OR prior_user->>'recovery_path_opened_at' IS NOT NULL
                       OR coalesce(current_user_row->>'external_id','')=''
                       OR current_user_row->>'expected_login_kind' IS DISTINCT FROM 'password'
                       OR current_user_row->>'admission_carrier' IS DISTINCT FROM lower(current_user_row->>'email')
                       OR prior_user-invite_fields IS DISTINCT FROM current_user_row-invite_fields THEN
                        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                            DETAIL='binding confirmation user activation is unproven';
                    END IF;
                ELSIF prior_user->>'invite_status' IS DISTINCT FROM 'ACTIVE'
                   OR prior_user-'email_verified_at' IS DISTINCT FROM current_user_row-'email_verified_at' THEN
                    RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                        DETAIL='binding email verification transition is unproven';
                END IF;

                logical_reads:=logical_reads+1;
                IF logical_reads>p_reads THEN
                    RAISE EXCEPTION 'binding confirmation projection read budget exceeded' USING ERRCODE='54000';
                END IF;
                WITH actual AS MATERIALIZED (
                    SELECT m.id,jsonb_build_array(m.xmin::text,m.ctid::text,to_jsonb(m)) AS state
                    FROM ONLY kaname.memberships m WHERE m.user_id=event_user
                    LIMIT p_rows-logical_rows+1
                )
                SELECT count(*)::integer,
                       coalesce(jsonb_agg(a.state ORDER BY a.id COLLATE "C"),'[]'::jsonb),
                       coalesce(jsonb_agg(a.state->2 ORDER BY a.id COLLATE "C"),'[]'::jsonb)
                INTO member_count,member_states,new_memberships FROM actual a;
                logical_rows:=logical_rows+member_count;
                IF logical_rows>p_rows THEN
                    RAISE EXCEPTION 'binding confirmation membership budget exceeded' USING ERRCODE='54000';
                END IF;
                old_memberships:=held->'memberships';
                IF event_kind='invite' THEN
                    -- The sealed activation attests a single preexisting
                    -- membership. It changes its state in place in this XID.
                    IF member_count<>1 OR jsonb_array_length(old_memberships) IS DISTINCT FROM 1
                       OR (old_memberships#>>'{0,id}',old_memberships#>>'{0,user_id}',old_memberships#>>'{0,account_id}')
                          IS DISTINCT FROM (event_member,event_user,event_home)
                       OR old_memberships#>>'{0,invited_by}' IS DISTINCT FROM prior_user->>'invited_by'
                       OR old_memberships#>>'{0,state}' IS DISTINCT FROM 'PENDING'
                       OR new_memberships#>>'{0,state}' IS DISTINCT FROM 'ACTIVE'
                       OR member_states#>>'{0,0}' IS DISTINCT FROM origin
                       OR (old_memberships->0)-ARRAY['state','updated_at']
                          IS DISTINCT FROM (new_memberships->0)-ARRAY['state','updated_at'] THEN
                        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                            DETAIL='binding confirmation membership transition is unproven';
                    END IF;
                ELSIF new_memberships IS DISTINCT FROM old_memberships THEN
                    RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                        DETAIL='binding email verification membership set changed';
                END IF;
                member_source:=jsonb_build_object('kind',31,'type','iam.user','id',event_user,'projection','');
                key:=jsonb_build_array(31,'iam.user',event_user,'')::text;
                current_index:=current_index||jsonb_build_object(key,jsonb_build_object(
                    'source',member_source,'states',member_states));
            END IF;

            -- For a user the row comparison above accounted for every field
            -- changed by the specific event. The rest of its graph, including
            -- every membership account, must compare identically. The old
            -- home account's whole graph must compare identically.
            current_graph:=kaname._authority_resource_projection_v2(current_index,coord.typ,coord.id);
            IF (coord.typ='iam.user' AND current_graph-'projection' IS DISTINCT FROM prior_graph-'projection')
               OR (coord.typ='iam.account' AND current_graph IS DISTINCT FROM prior_graph) THEN
                RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                    DETAIL='binding confirmation resource projection changed';
            END IF;
            BEGIN
                certificate:=kaname._authority_binding_stage_coordinate_certificate_v1(
                    witness->'index',witness->'catalog',p_binding,
                    current_graph||jsonb_build_object('ancestors','[]'::jsonb),held->'desired');
            EXCEPTION WHEN insufficient_privilege OR invalid_parameter_value OR feature_not_supported THEN
                RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001',
                    DETAIL='binding confirmation coordinate decisions changed';
            END;
            logical_rows:=logical_rows+(certificate->>'work')::integer;
            IF logical_rows>p_rows THEN
                RAISE EXCEPTION 'binding confirmation certificate budget exceeded' USING ERRCODE='54000';
            END IF;
            IF coord.typ='iam.account' THEN
                confirmed_homes:=confirmed_homes||jsonb_build_object(coord.id,true);
            END IF;
        END LOOP;
    END LOOP;
    RETURN NEXT;
END;
$confirm$;

-- Prove the same ordered ROOT intervals, current and historical homes,
-- birth identities, generations, transaction visibility and publication
-- effects as v4. Hand only the overlapping confirmations to the private
-- owner verifier. No extra source reads for the unchanged case.
DO $rebase$
DECLARE
    replacement text;
BEGIN
    SELECT prosrc INTO STRICT replacement FROM pg_catalog.pg_proc
    WHERE oid='kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure;
    replacement:=replace(replacement,$a$    base_rows integer:=observed_rows;$a$,
        $b$    base_rows integer:=observed_rows;
    overlap jsonb;
    checked record;$b$);
    replacement:=replace(replacement,$a$    -- Prevent a concurrent trigger replacement between validation and the$a$,
        $b$    IF jsonb_typeof(snapshot->'confirmation_projection') IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END IF;
    -- Prevent a concurrent trigger replacement between validation and the$b$);
    replacement:=replace(replacement,$a$            UNION ALL SELECT keys[2],account_revision,event_xid,keys FROM invited$a$,
        $b$            -- Only the invitee and the old home may already have been
            -- rejected. All four new objects and the membership stay hard.
            UNION ALL SELECT keys[2],account_revision,event_xid,keys[2:5]||keys[7:7] FROM invited$b$);
    replacement:=replace(replacement,$a$                   AND coalesce(bool_and(NOT (dependencies ?| keys) AND keys[2]<>keys[6]$a$,
        $b$                   AND coalesce(bool_and(NOT (dependencies ?| (keys[2:5]||keys[7:7])) AND keys[2]<>keys[6]$b$);
    replacement:=replace(replacement,$a$                   coalesce(bool_and(NOT (dependencies ?| ARRAY[user_id,account_id])),true)
                   AND count(DISTINCT (event_xid,user_id))=count(*) AS disjoint
            FROM verified$a$,
        $b$                   count(DISTINCT (event_xid,user_id))=count(*) AS disjoint
            FROM verified
        ), intersections AS (
            -- Use the same bounded materialized rows as the interval proof.
            -- Never run a second journal query on another RC snapshot.
            SELECT 'verify'::text AS kind,user_id,account_id,NULL::text AS membership_id,event_xid::text
            FROM verified WHERE dependencies ?| ARRAY[user_id,account_id]
            UNION ALL
            SELECT 'invite',keys[1],keys[6],keys[7],event_xid::text
            FROM invited WHERE dependencies ?| ARRAY[keys[1],keys[6]]$b$);
    replacement:=replace(replacement,$a$               p.disjoint AND v.disjoint AND b.disjoint AND i.disjoint
        INTO$a$,
        $b$               p.disjoint AND v.disjoint AND b.disjoint AND i.disjoint,
               (SELECT jsonb_agg(to_jsonb(x)) FROM intersections x)
        INTO$b$);
    replacement:=replace(replacement,$a$standalone_needed,invite_needed,invite_ready,covered,disjoint$a$,
        $b$standalone_needed,invite_needed,invite_ready,covered,disjoint,overlap$b$);
    replacement:=replace(replacement,$a$    IF verified_count>0 OR invited_count>0 THEN$a$,
        $b$    IF overlap IS NOT NULL THEN
        -- Complete coverage, exact totals and every non-candidate key were
        -- proved above. Do not wait for DDL while holding the writer gate.
        BEGIN
            LOCK TABLE ONLY kaname.accounts, ONLY kaname.users, ONLY kaname.memberships IN ACCESS SHARE MODE NOWAIT;
        EXCEPTION WHEN lock_not_available THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END;
        SELECT * INTO STRICT checked FROM kaname._authority_binding_confirm_projection_v1(
            p_binding,overlap,p_rows-used_rows,p_reads-read_cost);
        IF checked.logical_rows IS NULL OR checked.logical_rows NOT BETWEEN 1 AND p_rows-used_rows
           OR checked.logical_reads IS NULL OR checked.logical_reads NOT BETWEEN 1 AND p_reads-read_cost THEN
            RAISE EXCEPTION 'binding projection budget exceeded' USING ERRCODE='54000';
        END IF;
        used_rows:=used_rows+checked.logical_rows;
        read_cost:=read_cost+checked.logical_reads;
    END IF;
    IF verified_count>0 OR invited_count>0 THEN$b$);
    IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM 'ac3fc4bff58677fb7901fb078634d50ff703b03daa32b891d0115d5435c5b8f5' THEN
        RAISE EXCEPTION 'unexpected binding project projection verifier' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_stage_rebase_publication_v5(
        p_binding text,p_accounts text[],p_expected jsonb,p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
        RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',replacement);
END;
$rebase$;

DO $acl$
DECLARE grantee record;
BEGIN
    FOR grantee IN
        SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)'::regprocedure,
                        'kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)'::regprocedure,
                        'kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',grantee.fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$acl$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);
DROP FUNCTION kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer);
DROP FUNCTION kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer);
DROP FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer);
