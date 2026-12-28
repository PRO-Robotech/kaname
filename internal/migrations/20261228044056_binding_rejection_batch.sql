-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Partition the SQL owner's verified program in the same RR transaction. The
-- additional snapshot fields are owner-only and share its backend lifetime.
CREATE FUNCTION kaname.authority_binding_stage_capture_rejections_v1(p_binding text,p_rows integer,p_reads integer)
RETURNS TABLE(available boolean,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE
    storage oid;
    invoker oid;
    owner_oid oid;
    program jsonb;
    project text;
    verified_role text;
    tenant text;
    command_numbers integer[];
    members jsonb;
    audits jsonb;
    members_count integer;
    audits_count integer;
    read_cost constant integer := 6;
BEGIN
    IF current_setting('transaction_isolation')<>'repeatable read' OR p_binding IS NULL OR p_binding=''
       OR p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'invalid binding rejection capture' USING ERRCODE='42501';
    END IF;
    IF p_reads<read_cost THEN
        RAISE EXCEPTION 'binding rejection capture read budget exceeded' USING ERRCODE='54000';
    END IF;
    SELECT oid INTO STRICT invoker FROM pg_roles WHERE rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
    SELECT oid INTO STRICT owner_oid FROM pg_roles WHERE rolname=current_user;
    storage:=to_regclass('pg_temp.kaname_binding_sequence_snapshot');
    IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','EXECUTE')
       OR storage IS NULL OR NOT EXISTS(SELECT FROM pg_class WHERE oid=storage AND relowner=owner_oid AND relpersistence='t' AND relkind='r')
       OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid=storage AND a.grantee<>owner_oid) THEN
        RAISE EXCEPTION 'binding rejection capture requires owner snapshot' USING ERRCODE='42501';
    END IF;
    SELECT commands INTO program FROM pg_temp.kaname_binding_sequence_snapshot
    WHERE singleton AND backend=pg_backend_pid() AND stage_xid=pg_current_xact_id()::text AND invoker_oid=invoker
      AND binding_id=p_binding AND accounts IS NULL AND mirror IS NULL AND NOT consumed;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding rejection capture requires same-stage owner snapshot' USING ERRCODE='42501';
    END IF;
    SELECT b.resource_id,b.role_id,p.account_id INTO project,verified_role,tenant
    FROM ONLY kaname.access_bindings b JOIN ONLY kaname.projects p ON p.id=b.resource_id
    WHERE b.id=p_binding AND b.scope=3 AND b.resource_type='project' AND b.status='ACTIVE';
    IF NOT FOUND THEN
        RETURN QUERY SELECT false,0,read_cost;
        RETURN;
    END IF;

    -- A complete coordinate must consist solely of matched REJECTED member
    -- rows and their audit commands. Effects in each other coordinate retain
    -- their original ordinals and continue through the general replay.
    WITH commands AS MATERIALIZED (
        SELECT (c->>'coordinate')::integer AS coordinate_no,(c->>'command')::integer AS ordinal,
               c->'body' AS body,c#>>'{body,Kind}' AS kind
        FROM jsonb_array_elements(program) c
    ), coordinate_shapes AS (
        SELECT coordinate_no,count(*) FILTER (WHERE kind='audit') AS audits,
               min(body#>>'{Member,ObjectType}') FILTER (WHERE kind='audit') AS typ,
               min(body#>>'{Member,ObjectID}') FILTER (WHERE kind='audit') AS id
        FROM commands GROUP BY coordinate_no
        HAVING bool_and(kind IN ('members','audit'))
           AND count(DISTINCT jsonb_build_array(body#>>'{Member,ObjectType}',body#>>'{Member,ObjectID}')) FILTER (WHERE kind='audit')=1
           AND bool_and(body->>'Binding' IS NOT DISTINCT FROM p_binding AND body#>>'{Scope,Type}' IS NOT DISTINCT FROM 'project'
                        AND body#>>'{Scope,ID}' IS NOT DISTINCT FROM project) FILTER (WHERE kind='audit')
    ), member_rows AS MATERIALIZED (
        SELECT c.coordinate_no,c.ordinal,m.value AS row_value
        FROM commands c CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN c.kind='members'
             THEN c.body->'Members' ELSE '[]'::jsonb END) m(value)
    ), eligible AS MATERIALIZED (
        SELECT a.coordinate_no FROM coordinate_shapes a JOIN member_rows m USING(coordinate_no)
        GROUP BY a.coordinate_no,a.audits
        HAVING count(*)=a.audits AND count(*)=count(DISTINCT m.row_value->>'RuleFP')
           AND bool_and(m.row_value->>'BindingID' IS NOT DISTINCT FROM p_binding
             AND m.row_value->>'RoleID' IS NOT DISTINCT FROM verified_role AND m.row_value->>'VerificationStatus' IS NOT DISTINCT FROM 'REJECTED'
             AND m.row_value->>'ObjectType' IS NOT DISTINCT FROM a.typ AND m.row_value->>'ObjectID' IS NOT DISTINCT FROM a.id)
    )
    SELECT coalesce((SELECT array_agg(c.ordinal ORDER BY c.ordinal) FROM commands c JOIN eligible e USING(coordinate_no)),ARRAY[]::integer[]),
           coalesce((SELECT jsonb_agg(m.row_value ORDER BY m.ordinal) FROM member_rows m JOIN eligible e USING(coordinate_no)),'[]'::jsonb),
           coalesce((SELECT jsonb_agg(jsonb_build_object('id','evt_'||substr(replace(gen_random_uuid()::text,'-',''),1,22),
                    'payload',jsonb_build_object('binding_id',p_binding,'object_type',c.body#>>'{Member,ObjectType}',
                      'object_id',c.body#>>'{Member,ObjectID}','scope_type','project','scope_id',project,'reason','not contained in scope'))
                    ORDER BY c.ordinal) FROM commands c JOIN eligible e USING(coordinate_no) WHERE c.kind='audit'),'[]'::jsonb)
    INTO command_numbers,members,audits;
    members_count:=jsonb_array_length(members);
    audits_count:=jsonb_array_length(audits);
    IF members_count=0 OR members_count>4096 THEN
        RETURN QUERY SELECT false,0,read_cost;
        RETURN;
    END IF;
    IF members_count+audits_count>p_rows THEN
        RAISE EXCEPTION 'binding rejection capture row budget exceeded' USING ERRCODE='54000';
    END IF;
    IF cardinality(command_numbers)<>(SELECT count(DISTINCT n) FROM unnest(command_numbers) n) THEN
        RAISE EXCEPTION 'binding rejection command ordinals are not unique' USING ERRCODE='42501';
    END IF;
    ALTER TABLE pg_temp.kaname_binding_sequence_snapshot
        ADD COLUMN rejection_batch jsonb, ADD COLUMN rejection_batch_done boolean NOT NULL DEFAULT false;
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET rejection_batch=jsonb_build_object(
      'project',project,'role',verified_role,'tenant',tenant,'handled',command_numbers,'members',members,'audits',audits)
    WHERE singleton;
    RETURN QUERY SELECT true,members_count+audits_count,read_cost;
END;
$capture$;

CREATE FUNCTION kaname.authority_binding_stage_apply_rejections_v1(p_binding text,p_rows integer,p_reads integer)
RETURNS TABLE(handled integer[],logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $rejections$
DECLARE
    proof jsonb;
    snapshot jsonb;
    program jsonb;
    invoker oid;
    batch jsonb;
    project text;
    verified_role text;
    tenant text;
    decision_time timestamptz;
    members jsonb;
    audits jsonb;
    command_numbers integer[];
    changed integer;
    members_count integer;
    audits_count integer;
    read_cost constant integer := 8;
BEGIN
    IF p_binding IS NULL OR p_binding='' OR p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'invalid binding rejection batch' USING ERRCODE='42501';
    END IF;
    IF p_reads<read_cost THEN
        RAISE EXCEPTION 'binding rejection batch read budget exceeded' USING ERRCODE='54000';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding'
       OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'binding rejection batch requires signed global participant' USING ERRCODE='42501';
    END IF;
    invoker:=(proof->>'invoker_oid')::oid;
    IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)','EXECUTE')
       OR NOT has_table_privilege(invoker,'kaname.access_binding_target_members','SELECT')
       OR NOT has_table_privilege(invoker,'kaname.access_binding_target_members','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.access_binding_target_members','UPDATE')
       OR NOT has_table_privilege(invoker,'kaname.audit_outbox','INSERT')
       OR NOT has_table_privilege(invoker,'kaname.access_bindings','SELECT')
       OR NOT has_table_privilege(invoker,'kaname.projects','SELECT')
       OR NOT has_table_privilege(invoker,'kaname.active_account_ids','SELECT') THEN
        RETURN QUERY SELECT ARRAY[]::integer[],0,read_cost;
        RETURN;
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    program:=kaname._authority_sequence_store_v3();
    decision_time:=(proof->>'decision_at')::timestamptz;
    IF decision_time IS NULL OR snapshot->>'binding_id' IS DISTINCT FROM p_binding
       OR snapshot->>'consumed' IS DISTINCT FROM 'true' OR snapshot->'accounts' IS DISTINCT FROM 'null'::jsonb
       OR snapshot->'mirror' IS DISTINCT FROM 'null'::jsonb
       OR program#>>'{frozen,kind}' IS DISTINCT FROM 'binding.stage'
       OR program#>>'{frozen,binding}' IS DISTINCT FROM p_binding
       OR program#>'{frozen,epochs}' IS DISTINCT FROM snapshot->'epochs'
       OR program->>'family' IS DISTINCT FROM 'binding' OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array'
       OR (program->>'decision_at')::timestamptz IS DISTINCT FROM decision_time
       OR (snapshot->>'expires_at')::timestamptz<=decision_time THEN
        RAISE EXCEPTION 'binding rejection batch lacks finalized owner snapshot' USING ERRCODE='42501';
    END IF;
    batch:=snapshot->'rejection_batch';
    IF jsonb_typeof(batch) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'binding rejection batch was not prepared by the owner' USING ERRCODE='42501';
    END IF;
    -- A normal caller already holds this row. Never wait for a new lock after
    -- the final clock. Compare the same owner epoch before the first write.
    PERFORM FROM kaname.authority_binding_epoch WHERE scope='' FOR UPDATE NOWAIT;
    IF NOT FOUND OR kaname.authority_binding_epoch_read(NULL::text[]) IS DISTINCT FROM snapshot->'epochs' THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END IF;
    SELECT b.resource_id,b.role_id,p.account_id INTO project,verified_role,tenant
    FROM ONLY kaname.access_bindings b
    JOIN ONLY kaname.projects p ON p.id=b.resource_id
    JOIN kaname.active_account_ids a ON a.account_id=p.account_id
    WHERE b.id=p_binding AND b.scope=3 AND b.resource_type='project' AND b.status='ACTIVE';
    IF NOT FOUND OR project IS DISTINCT FROM batch->>'project'
       OR verified_role IS DISTINCT FROM batch->>'role' OR tenant IS DISTINCT FROM batch->>'tenant' THEN
        RAISE EXCEPTION 'binding rejection batch requires active project scope' USING ERRCODE='42501';
    END IF;

    SELECT coalesce(array_agg(n::integer ORDER BY n::integer),ARRAY[]::integer[])
    INTO command_numbers FROM jsonb_array_elements_text(batch->'handled') n;
    members:=batch->'members';audits:=batch->'audits';
    members_count:=jsonb_array_length(members);audits_count:=jsonb_array_length(audits);
    IF members_count+audits_count>p_rows THEN
        RAISE EXCEPTION 'binding rejection batch row budget exceeded' USING ERRCODE='54000';
    END IF;
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET rejection_batch_done=true
    WHERE singleton AND NOT rejection_batch_done;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding rejection batch already applied' USING ERRCODE='42501';
    END IF;

    -- Same key, time and transition as the prepared single-command upsert.
    INSERT INTO kaname.access_binding_target_members AS m
        (binding_id,role_id,rule_fp,object_type,object_id,verification_status,created_at,updated_at)
    SELECT p_binding,verified_role,r->>'RuleFP',r->>'ObjectType',r->>'ObjectID','REJECTED',now(),now()
    FROM jsonb_array_elements(members) r
    ON CONFLICT (binding_id,role_id,rule_fp,object_type,object_id) DO UPDATE
    SET verification_status=excluded.verification_status,updated_at=now()
    WHERE now()>=greatest(m.created_at,m.updated_at) AND m.verification_status IS DISTINCT FROM 'REJECTED';
    GET DIAGNOSTICS changed=ROW_COUNT;
    IF changed<>members_count THEN
        RAISE EXCEPTION 'binding rejection members differ from prepared program' USING ERRCODE='40001';
    END IF;
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
    SELECT a->>'id','iam.access_binding.containment_rejected',tenant,a->'payload',
           'pending',0,now(),now()
    FROM jsonb_array_elements(audits) a;
    GET DIAGNOSTICS changed=ROW_COUNT;
    IF changed<>audits_count THEN
        RAISE EXCEPTION 'binding rejection audits differ from prepared program' USING ERRCODE='42501';
    END IF;
    RETURN QUERY SELECT command_numbers,members_count+audits_count,read_cost;
END;
$rejections$;
-- Execute still requires the caller's original stage capability and privileges,
-- the owner-only prepared snapshot and its current transaction's signed proof.
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_capture_rejections_v1(text,integer,integer) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_apply_rejections_v1(text,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.authority_binding_stage_apply_rejections_v1(text,integer,integer);
DROP FUNCTION kaname.authority_binding_stage_capture_rejections_v1(text,integer,integer);
