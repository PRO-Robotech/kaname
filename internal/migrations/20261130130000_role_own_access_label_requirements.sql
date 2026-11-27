-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();

-- Resolve definitions for the role object after an enclosing writer holds its
-- physical OLD or reserves its insertion. Scope comes from the held account or
-- the actual parent account of the held project.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_access_label_hold_v1(
    p_actor jsonb,p_old jsonb,p_new jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE
    role_id text:=p_new->>'id';
    old_labels jsonb:=coalesce(p_old->'access_labels','{}'::jsonb);
    new_labels jsonb:=p_new->'access_labels';
    scope jsonb;
    account_id text;
    project_id text;
    observed jsonb;
    delta record;
    definition record;
    requirements jsonb:='[]'::jsonb;
    sources jsonb;
    used_rows integer;
    used_reads integer:=5;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
        RAISE EXCEPTION 'role access label definitions require READ COMMITTED' USING ERRCODE='25001';
    END IF;
    IF jsonb_typeof(p_actor) IS DISTINCT FROM 'object' OR p_actor-ARRAY['type','id']<>'{}'::jsonb
       OR jsonb_typeof(p_actor->'id') IS DISTINCT FROM 'string'
       OR jsonb_typeof(p_actor->'type') IS DISTINCT FROM 'string'
       OR coalesce(p_actor->>'type','') NOT IN ('user','service_account')
       OR coalesce(p_actor->>'id','') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR coalesce(role_id,'') COLLATE "C" !~ '^rol[a-zA-Z0-9_-]{1,61}$'
       OR p_new->'is_system' IS DISTINCT FROM 'false'::jsonb OR p_new->>'owner_module' IS NOT NULL
       OR p_new->>'cluster_id' IS NOT NULL
       OR (p_old IS NOT NULL AND (jsonb_typeof(p_old) IS DISTINCT FROM 'object'
            OR p_old->'id' IS DISTINCT FROM p_new->'id'
            OR p_old->'account_id' IS DISTINCT FROM p_new->'account_id'
            OR p_old->'project_id' IS DISTINCT FROM p_new->'project_id'
            OR p_old->'is_system' IS DISTINCT FROM p_new->'is_system'
            OR p_old->'owner_module' IS DISTINCT FROM p_new->'owner_module'
            OR NOT p_old ? 'access_labels'))
       OR kaname.access_labels_valid_v1(old_labels) IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(new_labels) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'invalid role access label image' USING ERRCODE='42501';
    END IF;

    used_rows:=4+(SELECT count(*) FROM jsonb_object_keys(old_labels))
                +(SELECT count(*) FROM jsonb_object_keys(new_labels));
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'role access label definition budget exhausted' USING ERRCODE='54000';
    END IF;
    SELECT to_jsonb(r) INTO observed FROM ONLY kaname.roles r WHERE r.id=role_id FOR UPDATE OF r NOWAIT;
    IF observed IS DISTINCT FROM p_old THEN
        RAISE EXCEPTION 'role access label OLD differs' USING ERRCODE='40001';
    END IF;
    scope:=kaname._authority_role_gen1_scope_v1(p_new,true);
    account_id:=scope#>>'{account,2,id}';
    project_id:=scope#>>'{project,2,id}';
    IF coalesce(account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR (project_id IS NULL AND p_new->>'account_id' IS DISTINCT FROM account_id)
       OR (project_id IS NOT NULL AND (project_id COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$'
            OR project_id IS DISTINCT FROM p_new->>'project_id'
            OR scope#>>'{project,2,account_id}' IS DISTINCT FROM account_id)) THEN
        RAISE EXCEPTION 'role access label definition scope differs' USING ERRCODE='42501';
    END IF;

    IF old_labels<>new_labels THEN
        LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
        FOR delta IN SELECT coalesce(o.key,n.key) AS changed_key,o.value AS old_value,n.value AS new_value
            FROM jsonb_each_text(old_labels) o FULL JOIN jsonb_each_text(new_labels) n USING (key)
            WHERE o.value COLLATE "C" IS DISTINCT FROM n.value COLLATE "C"
            ORDER BY coalesce(o.key,n.key) COLLATE "C"
        LOOP
            used_rows:=used_rows+CASE WHEN project_id IS NULL THEN 4 ELSE 5 END;
            used_reads:=used_reads+3;
            IF used_rows>p_rows OR used_reads>p_reads THEN
                RAISE EXCEPTION 'role access label definition budget exhausted' USING ERRCODE='54000';
            END IF;
            BEGIN
                SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
                INTO STRICT definition
                FROM (VALUES ('cluster','cluster_root'),('account',account_id),('project',project_id)) s(kind,id)
                JOIN ONLY kaname.authority_access_label_definition d ON (d.scope_kind,d.scope_id)=(s.kind,s.id)
                WHERE d.module='iam' AND d.resource='role' AND d.label_key=delta.changed_key LIMIT 2;
            EXCEPTION WHEN no_data_found OR too_many_rows THEN
                RAISE EXCEPTION 'role access label requires one applicable definition'
                  USING ERRCODE='42501',CONSTRAINT='role_own_access_label_definition';
            END;
            IF kaname.authority_access_label_definition_hold_v1(definition.scope_kind,definition.scope_id,'iam','role',
                delta.changed_key,definition.id,definition.revision,definition.row_xmin,definition.row_ctid,delta.new_value) IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'role access label value or definition changed'
                  USING ERRCODE='42501',CONSTRAINT='role_own_access_label_definition';
            END IF;
            requirements:=requirements||jsonb_build_array(jsonb_build_object('key',delta.changed_key,
                'old_value',delta.old_value,'new_value',delta.new_value,'definition_id',definition.id,
                'scope_kind',definition.scope_kind,'scope_id',definition.scope_id,'revision',definition.revision,
                'row_xmin',definition.row_xmin,'row_ctid',definition.row_ctid));
        END LOOP;
        sources:=kaname._authority_resource_access_label_sources_hold_v1(p_actor->>'type',p_actor->>'id',requirements,
            p_rows-used_rows,p_reads-used_reads);
        used_rows:=used_rows+(sources->>'rows')::integer;
        used_reads:=used_reads+(sources->>'reads')::integer;
        IF used_rows IS NULL OR used_rows>p_rows OR used_reads IS NULL OR used_reads>p_reads
           OR sources->'actor' IS DISTINCT FROM p_actor THEN
            RAISE EXCEPTION 'role access label source receipt differs' USING ERRCODE='42501';
        END IF;
    END IF;
    RETURN jsonb_build_object('id',role_id,'role_account',p_new->'account_id','role_project',p_new->'project_id',
        'old_labels',old_labels,'new_labels',new_labels,'actor',p_actor,
        'requirements',requirements,'sources',sources,'rows',used_rows,'reads',used_reads);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'role access label definitions are busy' USING ERRCODE='40001';
END;
$hold$;
-- +goose StatementEnd

-- The enclosing command supplies the final clock and consumes this private
-- receipt for the exact OLD and NEW reserved by that command.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_access_label_require_v1(
    p_receipt jsonb,p_actor jsonb,p_old jsonb,p_new jsonb,p_at timestamptz,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $require$
DECLARE
    old_labels jsonb:=coalesce(p_old->'access_labels','{}'::jsonb);
    new_labels jsonb:=p_new->'access_labels';
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_at IS NULL OR NOT isfinite(p_at) OR jsonb_typeof(p_receipt) IS DISTINCT FROM 'object'
       OR p_receipt->'id' IS DISTINCT FROM p_new->'id' OR p_receipt->'actor' IS DISTINCT FROM p_actor
       OR p_receipt->>'role_account' IS DISTINCT FROM p_new->>'account_id'
       OR p_receipt->>'role_project' IS DISTINCT FROM p_new->>'project_id'
       OR p_receipt->'old_labels' IS DISTINCT FROM old_labels OR p_receipt->'new_labels' IS DISTINCT FROM new_labels
       OR jsonb_typeof(p_receipt->'requirements') IS DISTINCT FROM 'array'
       OR (p_receipt->'requirements'='[]'::jsonb) IS DISTINCT FROM (old_labels=new_labels) THEN
        RAISE EXCEPTION 'role access label receipt differs from prepared role'
          USING ERRCODE='42501',CONSTRAINT='role_own_access_label_apply';
    END IF;
    IF old_labels=new_labels THEN
        RETURN jsonb_build_object('rows',0,'reads',0);
    END IF;
    IF p_receipt#>'{sources,actor}' IS DISTINCT FROM p_actor THEN
        RAISE EXCEPTION 'role access label source actor differs'
          USING ERRCODE='42501',CONSTRAINT='role_own_access_label_apply';
    END IF;
    BEGIN
        RETURN kaname._authority_resource_access_label_sources_require_v1(
            p_receipt->'sources',p_receipt->'requirements',p_at,p_rows,p_reads);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE EXCEPTION 'role access label Apply authority denied'
          USING ERRCODE='42501',CONSTRAINT='role_own_access_label_apply';
    END;
END;
$require$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE
    fn regprocedure;
    grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_own_access_label_hold_v1(jsonb,jsonb,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_role_own_access_label_require_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer,integer)'::regprocedure
    ]
    LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_role_own_access_label_require_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer,integer);
DROP FUNCTION kaname._authority_role_own_access_label_hold_v1(jsonb,jsonb,jsonb,integer,integer);
