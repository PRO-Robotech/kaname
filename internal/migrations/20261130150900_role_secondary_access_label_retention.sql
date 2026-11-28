-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Compile the complete materialized impact of the authored rules and the
-- protected metadata of the Role itself. All predicates come from held rows.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_graph_v1(
    p_old jsonb,p_new jsonb,p_catalog jsonb,p_prior jsonb,p_rule_change boolean,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $graph$
DECLARE
    sid text:=p_old->>'id'; models jsonb; dotted_types jsonb; source_index jsonb:='{}'; seen jsonb:='{}';
    todo jsonb[]; item integer:=1; key jsonb; kind integer; typ text; identifier text; model text; dotted text;
    source jsonb; state jsonb; row_value jsonb; graph jsonb; ancestors jsonb; ancestor jsonb; new_ancestors jsonb;
    scope_account text; scope_project text; holder_id text; holder_role text; member_type text; member_id text;
    object_ref text; subject text; relation_name text; coord text; output jsonb;
    candidate_keys jsonb:='{}'; root_ledger_keys jsonb:='{}'; member_census jsonb:='{}'; member_events jsonb:='{}';
    output_coordinates jsonb:='{}'; coordinate_keys jsonb:='{}';
    affected boolean; native_types constant text[]:=ARRAY['iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.accessBinding','iam.user'];
    graphs jsonb:='{}'; bindings jsonb:='{}'; coordinates jsonb:='{}'; required jsonb:='{}';
    facts jsonb:='[]'; entry record; n integer; source_bytes bigint:=0;
    used_rows integer:=0; used_reads integer:=0; work integer:=0;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_rows IS NULL OR p_reads IS NULL OR p_work IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads NOT BETWEEN 1 AND 4096 OR p_work NOT BETWEEN 1 AND 400000
       OR p_rule_change IS NULL OR jsonb_typeof(p_prior) IS DISTINCT FROM 'array' OR coalesce(sid,'')='' THEN
        RAISE EXCEPTION 'role retention graph budget or root differs' USING ERRCODE='54000';
    END IF;
    SELECT coalesce(sum(jsonb_array_length(coalesce(nullif(p_catalog#>ARRAY[part,'Resources'],'null'),'[]'))),0)::integer INTO work
      FROM unnest(ARRAY['Live','Retired']) part;
    IF work>=p_work THEN RAISE EXCEPTION 'role retention model work exhausted' USING ERRCODE='54000'; END IF;
    WITH names AS MATERIALIZED (
        SELECT DISTINCT r->>'ObjectType' AS model,(r->>'Module')||'.'||(r->>'Resource') AS dotted
          FROM unnest(ARRAY['Live','Retired']) part
          CROSS JOIN LATERAL jsonb_array_elements(coalesce(nullif(p_catalog#>ARRAY[part,'Resources'],'null'),'[]')) r
    ), unambiguous AS (
        SELECT n.model,n.dotted FROM (SELECT n.*,count(*) OVER (PARTITION BY n.model) model_count,
          count(*) OVER (PARTITION BY n.dotted) dotted_count FROM names n) n WHERE model_count=1 AND dotted_count=1
    )
    SELECT coalesce(jsonb_object_agg(n.model,n.dotted),'{}'),coalesce(jsonb_object_agg(n.dotted,n.model),'{}')
      INTO models,dotted_types FROM unambiguous n;
    IF models->>'iam_role' IS DISTINCT FROM 'iam.role' THEN RAISE EXCEPTION 'role retention model mapping differs' USING ERRCODE='42501'; END IF;

    -- -1 requests an output graph. 0 requests a coordinate projection, with
    -- optional complete canonical ancestry. Neither is a physical source key.
    todo:=ARRAY[jsonb_build_array(-1,'iam_role',sid,''),jsonb_build_array(22,'iam.role',sid,'')];
    IF p_rule_change THEN
        todo:=todo||ARRAY[jsonb_build_array(18,'role',sid,''),jsonb_build_array(12,'role',sid,''),jsonb_build_array(13,'role',sid,'')];
    END IF;
    FOR row_value IN SELECT value FROM jsonb_array_elements(p_prior) LOOP
        todo:=array_append(todo,jsonb_build_array(-1,row_value->>'object_type',row_value->>'object_id',''));
    END LOOP;
    WHILE item<=cardinality(todo) LOOP
        key:=todo[item];item:=item+1;kind:=(key->>0)::integer;typ:=key->>1;identifier:=key->>2;
        IF seen ? key::text THEN CONTINUE; END IF;
        work:=work+1;
        IF cardinality(todo)>16384 OR used_rows>p_rows OR work>p_work OR coalesce(typ,'')='' OR coalesce(identifier,'')='' THEN
            RAISE EXCEPTION 'role retention graph exceeds held source bounds' USING ERRCODE='54000';
        END IF;
        seen:=seen||jsonb_build_object(key::text,true);
        IF kind=-1 THEN
            dotted:=models->>typ;
            IF dotted IS NULL THEN RAISE EXCEPTION 'role retention output model is ambiguous' USING ERRCODE='42501'; END IF;
            output_coordinates:=output_coordinates||jsonb_build_object(jsonb_build_array(typ,identifier)::text,
                jsonb_build_object('object_type',dotted,'model_type',typ,'object_id',identifier));
            todo:=todo||ARRAY[jsonb_build_array(0,dotted,identifier,''),jsonb_build_array(21,dotted,identifier,''),
                jsonb_build_array(22,dotted,identifier,'')];
            FOREACH n IN ARRAY ARRAY[6,25,26,27,28,35] LOOP todo:=array_append(todo,jsonb_build_array(n,typ,identifier,'')); END LOOP;
            IF NOT dotted=ANY(native_types) THEN todo:=array_append(todo,jsonb_build_array(4,typ,identifier,'')); END IF;
            IF typ='cluster' THEN todo:=array_append(todo,jsonb_build_array(36,typ,identifier,'')); END IF;
            CONTINUE;
        ELSIF kind=0 THEN
            model:=dotted_types->>typ;
            IF model IS NULL THEN RAISE EXCEPTION 'role retention member model is ambiguous' USING ERRCODE='42501'; END IF;
            IF typ=ANY(native_types) THEN
                todo:=array_append(todo,jsonb_build_array(30,typ,identifier,''));
            ELSE
                todo:=array_append(todo,jsonb_build_array(2,typ,identifier,''));
                IF key->>3='ancestry' THEN todo:=array_append(todo,jsonb_build_array(3,model,identifier,'')); END IF;
            END IF;
            CONTINUE;
        END IF;

        IF used_reads>=p_reads THEN RAISE EXCEPTION 'role retention graph read budget exhausted' USING ERRCODE='54000'; END IF;
        source:=kaname._authority_role_retention_capture_v1(kind,typ,identifier,p_rows-used_rows);
        used_rows:=used_rows+jsonb_array_length(source->'states');used_reads:=used_reads+1;
        work:=work+jsonb_array_length(source->'states');source_bytes:=source_bytes+octet_length(source::text)+octet_length(key::text)+8;
        IF work>p_work OR source_bytes>33554432 THEN RAISE EXCEPTION 'role retention graph capture exceeds budget' USING ERRCODE='54000'; END IF;
        source_index:=source_index||jsonb_build_object(key::text,source);
        IF kind=8 THEN
            row_value:=source#>'{states,0,2}'; holder_role:=row_value->>'role_id';
            IF jsonb_array_length(source->'states')<>1 OR row_value->>'id' IS DISTINCT FROM identifier THEN
                RAISE EXCEPTION 'role retention binding differs' USING ERRCODE='40001';
            END IF;
            FOR n IN 9..11 LOOP todo:=array_append(todo,jsonb_build_array(n,'binding',identifier,'')); END LOOP;
            IF nullif(holder_role,'') IS NOT NULL THEN
                todo:=todo||ARRAY[jsonb_build_array(12,'role',holder_role,''),jsonb_build_array(13,'role',holder_role,'')];
            END IF;
        END IF;
        FOR state IN SELECT value FROM jsonb_array_elements(source->'states') LOOP
            row_value:=state->2;
            CASE kind
              WHEN 10 THEN
                coord:=jsonb_build_array(identifier,row_value->>'object_type',row_value->>'object_id')::text;
                member_census:=member_census||jsonb_build_object(coord,true);
              WHEN 18 THEN todo:=array_append(todo,jsonb_build_array(8,'binding',row_value->>'id',''));
              WHEN 21 THEN todo:=array_append(todo,jsonb_build_array(8,'binding',row_value->>'binding_id',''));
              WHEN 3 THEN
                dotted:=models->>(row_value->>'parent_type');
                IF dotted IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(0,dotted,row_value->>'parent_id','')); END IF;
              WHEN 1,2,4,30,31 THEN
                scope_account:=NULL;scope_project:=NULL;
                CASE kind
                  WHEN 2 THEN scope_account:=row_value->>'parent_account_id';scope_project:=row_value->>'parent_project_id';
                  WHEN 4 THEN scope_account:=row_value->>'account_id';scope_project:=row_value->>'project_id';
                  WHEN 30 THEN
                    CASE typ
                      WHEN 'iam.account' THEN scope_account:=identifier;
                      WHEN 'iam.project' THEN scope_project:=identifier;scope_account:=row_value->>'account_id';
                      WHEN 'iam.user' THEN todo:=array_append(todo,jsonb_build_array(31,typ,identifier,''));
                      WHEN 'iam.accessBinding' THEN
                        IF row_value->>'resource_type'='account' THEN scope_account:=row_value->>'resource_id';
                        ELSIF row_value->>'resource_type'='project' THEN scope_project:=row_value->>'resource_id'; END IF;
                      ELSE scope_account:=row_value->>'account_id';scope_project:=row_value->>'project_id';
                    END CASE;
                  ELSE scope_account:=row_value->>'account_id';
                END CASE;
                IF nullif(scope_account,'') IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(23,'account',scope_account,'')); END IF;
                IF nullif(scope_project,'') IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',scope_project,'')); END IF;
              WHEN 11,22,35 THEN
                holder_id:=row_value->>'binding_id';
                IF kind IN (22,35) THEN todo:=array_append(todo,jsonb_build_array(8,'binding',holder_id,'')); END IF;
                subject:=CASE WHEN row_value->>'fga_user'='user:*' THEN 'system_class:authenticated' ELSE row_value->>'fga_user' END;
                relation_name:=row_value->>'relation';
                IF kind=35 AND (typ,identifier)=('iam_role',sid) THEN
                    root_ledger_keys:=root_ledger_keys||jsonb_build_object(jsonb_build_array(relation_name,subject)::text,true);
                END IF;
                IF row_value->>'source' IS DISTINCT FROM 'member' THEN CONTINUE; END IF;
                member_type:=row_value->>'member_object_type';member_id:=row_value->>'member_object_id';
                affected:=(member_type,member_id)=('iam.role',sid) OR (kind=11 AND p_rule_change AND
                    source_index#>>ARRAY[jsonb_build_array(8,'binding',identifier,'')::text,'states','0','2','role_id']=sid);
                IF kind=35 THEN
                    coord:=jsonb_build_array(holder_id,member_type,member_id)::text;
                    IF NOT coordinate_keys ? coord THEN
                        coordinate_keys:=coordinate_keys||jsonb_build_object(coord,true);
                        todo:=array_append(todo,jsonb_build_array(0,member_type,member_id,'ancestry'));
                    END IF;
                END IF;
                IF NOT affected THEN CONTINUE; END IF;
                object_ref:=row_value->>'object';model:=split_part(object_ref,':',1);
                IF coalesce(model,'')='' OR coalesce(member_id,'')='' OR object_ref IS DISTINCT FROM model||':'||member_id
                   OR NOT (dotted_types ? member_type) THEN
                    RAISE EXCEPTION 'role retention ledger origin differs' USING ERRCODE='42501';
                END IF;
                coord:=jsonb_build_array(model,member_id)::text;
                candidate_keys:=candidate_keys||jsonb_build_object(jsonb_build_array(model,member_id,relation_name,subject)::text,true);
                member_events:=jsonb_set(member_events,ARRAY[coord],coalesce(member_events->coord,'{}')||
                    jsonb_build_object(jsonb_build_array(member_type,member_id)::text,true));
                -- A ledger-only coordinate is an OLD holder, never a normal
                -- object candidate. Queue the binding pass as well so it
                -- can clean the ledger when no object candidate is left.
                IF kind=11 AND NOT member_census ? jsonb_build_array(holder_id,member_type,member_id)::text THEN
                    member_events:=jsonb_set(member_events,ARRAY[coord],(member_events->coord)||
                        jsonb_build_object(jsonb_build_array('iam.accessBinding',holder_id)::text,true));
                END IF;
                todo:=array_append(todo,jsonb_build_array(-1,model,member_id,''));
              ELSE NULL;
            END CASE;
        END LOOP;
    END LOOP;
    IF source_index#>ARRAY[jsonb_build_array(30,'iam.role',sid,'')::text,'states','0','2'] IS DISTINCT FROM p_old THEN
        RAISE EXCEPTION 'role retention physical role changed' USING ERRCODE='40001';
    END IF;
    IF cardinality(todo)>16384 OR (SELECT count(*) FROM jsonb_object_keys(coordinate_keys))>4096 THEN
        RAISE EXCEPTION 'role retention coordinate bound exceeded' USING ERRCODE='54000';
    END IF;
    FOR entry IN SELECT o.key,o.value FROM jsonb_each(output_coordinates) o LOOP
        output:=entry.value;model:=output->>'model_type';identifier:=output->>'object_id';
        graph:=kaname._authority_resource_object_graph_v2(source_index,output->>'object_type',model,identifier);
        bindings:=bindings||(graph->'bindings');required:=required||(graph->'required');
        graphs:=graphs||jsonb_build_object(entry.key,graph||output);
        source:=kaname._authority_resource_require_capture_v2(source_index,6,model,identifier);
        FOR row_value IN SELECT value->2 FROM jsonb_array_elements(source->'states') LOOP
            relation_name:=row_value->>'relation';subject:=row_value->>'subject';
            IF (model,identifier)=('iam_role',sid) AND (relation_name,subject) IS NOT DISTINCT FROM ('account','account:'||(p_old->>'account_id')) THEN
                CONTINUE;
            END IF;
            IF candidate_keys ? jsonb_build_array(model,identifier,relation_name,subject)::text THEN
                facts:=facts||jsonb_build_array(jsonb_build_object('object_type',model,'object_id',identifier,'relation',relation_name,'subject',subject));
            ELSIF (model,identifier)=('iam_role',sid) AND NOT root_ledger_keys ? jsonb_build_array(relation_name,subject)::text THEN
                RAISE EXCEPTION 'role retention physical fact has no held ledger' USING ERRCODE='42501';
            END IF;
        END LOOP;
        work:=work+1+(graph->>'holder_count')::integer+jsonb_array_length(source->'states');
        IF work>p_work THEN RAISE EXCEPTION 'role retention output graph work exhausted' USING ERRCODE='54000'; END IF;
    END LOOP;
    FOR coord IN SELECT k FROM jsonb_object_keys(coordinate_keys) k LOOP
        key:=coord::jsonb;
        graph:=kaname._authority_resource_projection_v2(source_index,key->>1,key->>2);
        ancestors:=kaname._authority_resource_ancestor_graph_v2(source_index,p_catalog,graph);
        required:=required||(graph->'required')||(ancestors->'required');
        IF (key->>1,key->>2)=('iam.role',sid) THEN graph:=jsonb_set(graph,'{projection}',p_new); END IF;
        new_ancestors:='[]';
        FOR ancestor IN SELECT value FROM jsonb_array_elements(ancestors->'ancestors') LOOP
            IF (ancestor->>'object_type',ancestor->>'object_id')=('iam.role',sid) THEN
                ancestor:=jsonb_set(ancestor,'{projection}',p_new);
            END IF;
            new_ancestors:=new_ancestors||jsonb_build_array(ancestor);
        END LOOP;
        coordinates:=coordinates||jsonb_build_object(coord,graph||jsonb_build_object('ancestors',new_ancestors));
        work:=work+1+jsonb_array_length(new_ancestors);
        IF work>p_work THEN RAISE EXCEPTION 'role retention member projection work exhausted' USING ERRCODE='54000'; END IF;
    END LOOP;
    RETURN jsonb_build_object('index',source_index,'candidate_facts',facts,'outputs',output_coordinates,'member_events',member_events,
        'plan',jsonb_build_object('required',required,'bindings',bindings,'coordinates',coordinates,'graphs',graphs),
        'rows',used_rows,'reads',used_reads,'work',work);
END;
$graph$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_event_targets_v1(p_facts jsonb,p_graph jsonb,p_sid text)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $targets$
DECLARE refs jsonb;
BEGIN
    WITH affected AS MATERIALIZED (
        SELECT DISTINCT jsonb_build_array(f.fact->>'object_type',f.fact->>'object_id')::text key
          FROM jsonb_array_elements(p_facts) f(fact)
    ), targets AS (
        SELECT jsonb_build_array(o.value->>'object_type',o.value->>'object_id') AS ref
          FROM affected a CROSS JOIN LATERAL (SELECT p_graph#>ARRAY['outputs',a.key] AS value) o
        UNION
        SELECT e.key::jsonb FROM affected a CROSS JOIN LATERAL jsonb_object_keys(coalesce(p_graph#>ARRAY['member_events',a.key],'{}')) e(key)
    )
    SELECT coalesce(jsonb_agg(t.ref ORDER BY t.ref::text COLLATE "C"),'[]') INTO refs FROM targets t
      WHERE t.ref<>jsonb_build_array('iam.role',p_sid);
    RETURN refs;
END;
$targets$;
-- +goose StatementEnd

-- Reserve the exact queue coordinates before the Role decision clock.
-- The final fact selection consumes only events for facts it marks dirty.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_reserve_events_v1(p_graph jsonb,p_prior jsonb,p_sid text,p_invoker oid,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE refs jsonb; item jsonb; ident bigint; events jsonb:='{}'; used integer; queue oid:='kaname.resource_reconcile_outbox'::regclass;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    refs:=kaname._authority_role_retention_event_targets_v1((p_graph->'candidate_facts')||p_prior,p_graph,p_sid);
    used:=jsonb_array_length(refs);
    IF used=0 THEN RETURN jsonb_build_object('events',events,'rows',0,'reads',0); END IF;
    IF p_rows IS NULL OR p_rows<used*2+4 OR p_reads IS NULL OR p_reads<used*2+4
       OR p_rows>100000 OR p_reads>4096 THEN
        RAISE EXCEPTION 'role retention event reservation exceeds budget' USING ERRCODE='54000';
    END IF;
    IF NOT has_table_privilege(p_invoker,queue,'INSERT')
       OR to_regclass(pg_get_serial_sequence('kaname.resource_reconcile_outbox','id')) IS DISTINCT FROM 'kaname.resource_reconcile_outbox_id_seq'::regclass
       OR EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=queue OR i.inhparent=queue) THEN
        RAISE EXCEPTION 'role retention event queue differs' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.resource_reconcile_outbox IN ROW EXCLUSIVE MODE NOWAIT;
    FOR item IN SELECT value FROM jsonb_array_elements(refs) LOOP
        IF coalesce(item->>0,'')='' OR coalesce(item->>1,'')='' THEN
            RAISE EXCEPTION 'role retention event coordinate differs' USING ERRCODE='42501';
        END IF;
        ident:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF ident<=0 OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(ident::text))
           OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox q WHERE q.id=ident) THEN
            RAISE EXCEPTION 'role retention event slot changed' USING ERRCODE='40001';
        END IF;
        events:=events||jsonb_build_object(item::text,jsonb_build_object('id',ident,'object_type',item->>0,'object_id',item->>1,
            'event_type','mirror.upsert','created_at',transaction_timestamp(),'sent_at',NULL,'last_error',NULL,'attempt_count',0));
    END LOOP;
    RETURN jsonb_build_object('events',events,'rows',2*used+4,'reads',2*used+4);
END;
$reserve$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_queue_events_v1(p_generation jsonb,p_facts jsonb,p_sid text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $enqueue$
DECLARE ref jsonb; stored jsonb; event jsonb; data kaname.resource_reconcile_outbox;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    FOR ref IN SELECT value FROM jsonb_array_elements(kaname._authority_role_retention_event_targets_v1(p_facts,p_generation,p_sid)) LOOP
        event:=p_generation#>ARRAY['events',ref::text];
        IF jsonb_typeof(event) IS DISTINCT FROM 'object' OR (event->>'object_type',event->>'object_id') IS DISTINCT FROM (ref->>0,ref->>1)
           OR event->>'event_type' IS DISTINCT FROM 'mirror.upsert' THEN
            RAISE EXCEPTION 'role retention event is outside the reservation' USING ERRCODE='42501';
        END IF;
        data:=jsonb_populate_record(NULL::kaname.resource_reconcile_outbox,event);
        INSERT INTO kaname.resource_reconcile_outbox AS q(id,object_type,object_id,event_type,created_at,attempt_count)
          OVERRIDING SYSTEM VALUE VALUES(data.id,data.object_type,data.object_id,data.event_type,data.created_at,data.attempt_count)
          RETURNING to_jsonb(q) INTO STRICT stored;
        IF stored IS DISTINCT FROM event THEN RAISE EXCEPTION 'role retention queued event changed' USING ERRCODE='40001'; END IF;
    END LOOP;
END;
$enqueue$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_retention_graph_v1(jsonb,jsonb,jsonb,jsonb,boolean,integer,integer,integer)'::regprocedure,
        'kaname._authority_role_retention_event_targets_v1(jsonb,jsonb,text)'::regprocedure,
        'kaname._authority_role_retention_reserve_events_v1(jsonb,jsonb,text,oid,integer,integer)'::regprocedure,
        'kaname._authority_role_retention_queue_events_v1(jsonb,jsonb,text)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
          CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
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

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_role_retention_capture_v1(integer,text,text,integer)','73c2b1820d89c75c8c1dcea5578bff47d588f33acae77fafb9f4d1e38b97e931','cd626d84cd41a60d23626aae97f1e16c249eb54e2501a24e8273022f166f5701',jsonb_build_array(
jsonb_build_array($previous$        WHEN 1 THEN table_name:='projects'; predicate:='r.id=$2';
$previous$,$changed$        WHEN 1 THEN table_name:='projects'; predicate:='r.id=$2';
        WHEN 2 THEN table_name:='resource_mirror'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 3 THEN table_name:='resource_parent_edge'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 4 THEN table_name:='resource_registration_scope'; predicate:='r.object_type=$1 AND r.object_id=$2';
$changed$),
jsonb_build_array($previous$        WHEN 12,30 THEN table_name:='roles'; predicate:='r.id=$2';
        WHEN 13 THEN table_name:='role_rule_selectors'; predicate:='r.role_id=$2';
$previous$,$changed$        WHEN 12 THEN table_name:='roles'; predicate:='r.id=$2';
        WHEN 13 THEN table_name:='role_rule_selectors'; predicate:='r.role_id=$2';
        WHEN 18 THEN table_name:='access_bindings'; predicate:='r.role_id=$2';
$changed$),
jsonb_build_array($previous$        WHEN 35 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.object=$1::text||'':''||$2::text';
$previous$,$changed$        WHEN 30 THEN
          table_name:=CASE p_type
            WHEN 'iam.account' THEN 'accounts' WHEN 'iam.project' THEN 'projects' WHEN 'iam.role' THEN 'roles'
            WHEN 'iam.group' THEN 'groups' WHEN 'iam.serviceAccount' THEN 'service_accounts' WHEN 'iam.user' THEN 'users'
            WHEN 'iam.accessBinding' THEN 'access_bindings' END;
          IF table_name IS NULL THEN RAISE EXCEPTION 'role retention native source type differs' USING ERRCODE='42501'; END IF;
          predicate:='r.id=$2';
        WHEN 31 THEN table_name:='memberships'; predicate:='r.user_id=$2';
        WHEN 35 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.object=$1::text||'':''||$2::text';
        WHEN 36 THEN table_name:='cluster_admin_grants'; predicate:='r.cluster_id=$2';
$changed$)
)),
        ('authority_role_own_retention_prepare_v1(integer,integer,integer)','fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86','faf6c34b77d3752a86a142ffcf572e36133d15c4e0aeb661a3411e1d9210d0a7',jsonb_build_array(
jsonb_build_array($previous$    expected jsonb; previous jsonb; state jsonb; scope jsonb; sid text:=cmd->>'id';
    account_id text; project_id text; bundle record; catalog jsonb;
    source_index jsonb:='{}'; packet jsonb; graph jsonb; plan jsonb; inputs jsonb;
    source jsonb; data jsonb; k jsonb; kind integer; members jsonb; output_ledger jsonb;
    todo jsonb[]; item integer:=1; holder_id text; coordinate text;
    coordinates jsonb:='{}'; needed jsonb; protected_facts jsonb; ledger_keys jsonb;
$previous$,$changed$    expected jsonb; previous jsonb; sid text:=cmd->>'id'; bundle record; catalog jsonb;
    source_index jsonb; packet jsonb; census jsonb; plan jsonb; inputs jsonb; data jsonb; events jsonb;
$changed$),
jsonb_build_array($previous$    IF cmd#>'{own_label_retention,safe}'='true'::jsonb OR jsonb_typeof(cmd->'own_label_receipt') IS DISTINCT FROM 'object' THEN
$previous$,$changed$    IF jsonb_typeof(cmd->'own_label_receipt') IS DISTINCT FROM 'object'
       OR (cmd#>'{own_label_retention,safe}'='true'::jsonb AND cmd#>'{request,rules}' IS DISTINCT FROM 'true'::jsonb) THEN
$changed$),
jsonb_build_array($previous$    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
    account_id:=scope#>>'{account,2,id}';project_id:=scope#>>'{project,2,id}';
$previous$,$changed$    IF NOT rule_change AND cmd#>'{own_label_retention,safe}'='true'::jsonb THEN RETURN NULL; END IF;
    PERFORM kaname._authority_role_gen1_scope_v1(previous,true);
$changed$),
jsonb_build_array($previous$    IF rule_change THEN
        IF used_rows>=p_rows OR used_reads+2>p_reads THEN
            RAISE EXCEPTION 'role retention secondary source budget exhausted' USING ERRCODE='54000';
        END IF;
        IF EXISTS(SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.access_binding_emitted_tuples l ON l.binding_id=b.id
          WHERE b.role_id=sid AND l.source='member' AND (l.object,l.member_object_type,l.member_object_id)
            IS DISTINCT FROM ('iam_role:'||sid,'iam.role',sid)) THEN
            RETURN NULL;
        END IF;
        used_rows:=used_rows+1;used_reads:=used_reads+2;
    END IF;
$previous$,$changed$    LOCK TABLE ONLY kaname.groups,ONLY kaname.service_accounts,ONLY kaname.users,ONLY kaname.memberships,
        ONLY kaname.resource_mirror,ONLY kaname.resource_registration_scope,ONLY kaname.cluster_admin_grants IN SHARE MODE NOWAIT;
$changed$),
jsonb_build_array($previous$    todo:=ARRAY[
        jsonb_build_array(30,'iam.role',sid,''),jsonb_build_array(23,'account',account_id,''),
        jsonb_build_array(6,'iam_role',sid,''),jsonb_build_array(25,'iam_role',sid,''),jsonb_build_array(26,'iam_role',sid,''),
        jsonb_build_array(27,'iam_role',sid,''),jsonb_build_array(28,'iam_role',sid,''),
        jsonb_build_array(21,'iam.role',sid,''),jsonb_build_array(22,'iam.role',sid,''),jsonb_build_array(35,'iam_role',sid,'')];
    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
    IF rule_change THEN
        todo:=todo||ARRAY[jsonb_build_array(12,'role',sid,''),jsonb_build_array(13,'role',sid,'')];
    END IF;
    WHILE item<=cardinality(todo) LOOP
        k:=todo[item];item:=item+1;kind:=(k->>0)::integer;
        IF source_index ? k::text THEN CONTINUE; END IF;
        IF cardinality(todo)>4096 OR used_rows>p_rows OR used_reads>=p_reads THEN
            RAISE EXCEPTION 'role retention capture budget exhausted' USING ERRCODE='54000';
        END IF;
        source:=kaname._authority_role_retention_capture_v1(kind,k->>1,k->>2,p_rows-used_rows);
        source_index:=source_index||jsonb_build_object(k::text,source);
        used_rows:=used_rows+jsonb_array_length(source->'states');used_reads:=used_reads+1;
        IF kind IN (21,22,35) THEN
            FOR state IN SELECT value FROM jsonb_array_elements(source->'states') LOOP
                holder_id:=state->2->>'binding_id';
                IF coalesce(holder_id,'')='' THEN RAISE EXCEPTION 'role retention holder absent' USING ERRCODE='42501'; END IF;
                k:=jsonb_build_array(8,'binding',holder_id,'');
                IF NOT source_index ? k::text AND NOT k=ANY(todo) THEN todo:=array_append(todo,k); END IF;
            END LOOP;
        ELSIF kind=8 THEN
            IF jsonb_array_length(source->'states')<>1 THEN RAISE EXCEPTION 'role retention binding changed' USING ERRCODE='40001'; END IF;
            FOR kind IN 9..11 LOOP todo:=array_append(todo,jsonb_build_array(kind,'binding',k->>2,'')); END LOOP;
            IF nullif(source#>>'{states,0,2,role_id}','') IS NOT NULL THEN
                data:=source#>'{states,0,2,role_id}';
                todo:=todo||ARRAY[jsonb_build_array(12,'role',data,''),jsonb_build_array(13,'role',data,'')];
            END IF;
        END IF;
        IF octet_length(source_index::text)>33554432 THEN
            RAISE EXCEPTION 'role retention source byte budget exhausted' USING ERRCODE='54000';
        END IF;
    END LOOP;
    IF source_index#>ARRAY[jsonb_build_array(30,'iam.role',sid,'')::text,'states','0','2'] IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'role retention physical role changed' USING ERRCODE='40001';
    END IF;
    members:=kaname._authority_resource_require_capture_v2(source_index,22,'iam.role',sid)->'states';
    output_ledger:=kaname._authority_resource_require_capture_v2(source_index,35,'iam_role',sid)->'states';
    IF members IS DISTINCT FROM output_ledger OR EXISTS(SELECT FROM jsonb_array_elements(members) l WHERE
        l#>>'{2,source}' IS DISTINCT FROM 'member' OR l#>>'{2,object}' IS DISTINCT FROM 'iam_role:'||sid
        OR l#>>'{2,member_object_type}' IS DISTINCT FROM 'iam.role' OR l#>>'{2,member_object_id}' IS DISTINCT FROM sid) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_object_agg(jsonb_build_array(l#>>'{2,relation}',CASE WHEN l#>>'{2,fga_user}'='user:*'
        THEN 'system_class:authenticated' ELSE l#>>'{2,fga_user}' END)::text,true),'{}')
      INTO ledger_keys FROM jsonb_array_elements(members) l;
    source:=kaname._authority_resource_require_capture_v2(source_index,6,'iam_role',sid);
    IF EXISTS(SELECT FROM jsonb_array_elements(source->'states') s WHERE
       (s#>>'{2,relation}',s#>>'{2,subject}') IS DISTINCT FROM ('account','account:'||(previous->>'account_id'))
       AND NOT ledger_keys ? jsonb_build_array(s#>>'{2,relation}',s#>>'{2,subject}')::text) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('object_type','iam_role','object_id',sid,'relation',s#>>'{2,relation}',
        'subject',s#>>'{2,subject}') ORDER BY (s#>>'{2,relation}') COLLATE "C",(s#>>'{2,subject}') COLLATE "C"),'[]')
      INTO protected_facts FROM jsonb_array_elements(source->'states') s
      WHERE ledger_keys ? jsonb_build_array(s#>>'{2,relation}',s#>>'{2,subject}')::text
        AND (s#>>'{2,relation}',s#>>'{2,subject}') IS DISTINCT FROM ('account','account:'||(previous->>'account_id'));

    graph:=kaname._authority_resource_object_graph_v2(source_index,'iam.role','iam_role',sid);
    source:=kaname._authority_resource_projection_v2(source_index,'iam.role',sid);
    IF source->'present' IS DISTINCT FROM 'true'::jsonb OR source->'projection' IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'role retention projection differs' USING ERRCODE='42501';
    END IF;
    needed:=(graph->'required')||(source->'required');
    source:=jsonb_set(source,'{projection}',expected)||jsonb_build_object('ancestors','[]'::jsonb);
    FOR holder_id IN SELECT DISTINCT l#>>'{2,binding_id}' FROM jsonb_array_elements(members) l LOOP
        coordinate:=jsonb_build_array(holder_id,'iam.role',sid)::text;
        coordinates:=coordinates||jsonb_build_object(coordinate,source);
    END LOOP;
    plan:=jsonb_build_object('required',needed,'bindings',graph->'bindings','coordinates',coordinates,
        'graphs',jsonb_build_object(jsonb_build_array('iam_role',sid)::text,
            graph||jsonb_build_object('object_type','iam.role','model_type','iam_role','object_id',sid)));

    IF used_reads+2>p_reads OR used_rows>=p_rows THEN RAISE EXCEPTION 'role retention carry budget exhausted' USING ERRCODE='54000'; END IF;
$previous$,$changed$    IF used_reads+2>p_reads OR used_rows>=p_rows THEN RAISE EXCEPTION 'role retention carry budget exhausted' USING ERRCODE='54000'; END IF;
$changed$),
jsonb_build_array($previous$ORDER BY f.relation COLLATE "C",f.subject COLLATE "C"$previous$,$changed$ORDER BY f.object_type COLLATE "C",f.object_id COLLATE "C",f.relation COLLATE "C",f.subject COLLATE "C"$changed$),
jsonb_build_array($previous$    IF EXISTS(SELECT FROM jsonb_array_elements(prior_facts) f WHERE (f->>'object_type',f->>'object_id') IS DISTINCT FROM ('iam_role',sid)) THEN
        RETURN NULL;
    END IF;
    used_rows:=used_rows+1+fact_count;used_reads:=used_reads+2;
    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
$previous$,$changed$    used_rows:=used_rows+1+fact_count;used_reads:=used_reads+2;
    work:=used_rows+used_reads+fact_count;
    census:=kaname._authority_role_retention_graph_v1(previous,expected,catalog,prior_facts,rule_change,
        p_rows-used_rows,p_reads-used_reads,p_work-work);
    source_index:=census->'index';plan:=census->'plan';
    used_rows:=used_rows+(census->>'rows')::integer;used_reads:=used_reads+(census->>'reads')::integer;
    work:=work+(census->>'work')::integer;
    events:=kaname._authority_role_retention_reserve_events_v1(census,prior_facts,sid,(proof->>'invoker_oid')::oid,
        p_rows-used_rows,p_reads-used_reads);
    used_rows:=used_rows+(events->>'rows')::integer;used_reads:=used_reads+(events->>'reads')::integer;
    work:=work+(events->>'rows')::integer+(events->>'reads')::integer;
$changed$),
jsonb_build_array($previous$        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
$previous$,$changed$        'old',previous,'new',expected,'candidate_facts',census->'candidate_facts','prior_generation',prior_generation,'prior_facts',prior_facts,
        'outputs',census->'outputs','member_events',census->'member_events','events',events->'events');
$changed$)
)),
        ('authority_role_own_retention_verify_v1(jsonb,integer)','10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5','a3bf902233b719d61f0b2eb28e992fd9c627409ab04831c438bae591efc473a4',jsonb_build_array(
jsonb_build_array($previous$        'candidate_facts',packet->'candidate_facts','prior_facts',packet->'prior_facts','work',p_work-work,
$previous$,$changed$        'candidate_facts',packet->'candidate_facts','prior_facts',packet->'prior_facts','work',p_work-work,
        'outputs',packet->'outputs','member_events',packet->'member_events','events',packet->'events',
$changed$)
)),
        ('_authority_role_retention_publish_v1(jsonb,jsonb,jsonb,timestamptz)','05692a912b37fa7dd551b756465cbf47a6ab08a589623ab06b8b22aa91eea150','bcf2e75d6e27a41c27bbf8f181960b8cb4f7048c073abae477d1266fbc4b4dd5',jsonb_build_array(
jsonb_build_array($previous$    IF jsonb_typeof(facts) IS DISTINCT FROM 'array' OR EXISTS(SELECT FROM jsonb_array_elements(facts) f
       WHERE (f->>'object_type',f->>'object_id') IS DISTINCT FROM ('iam_role',sid)) THEN
$previous$,$changed$    IF jsonb_typeof(facts) IS DISTINCT FROM 'array' OR jsonb_typeof(generation->'outputs') IS DISTINCT FROM 'object'
       OR EXISTS(SELECT FROM jsonb_array_elements(facts) f
           WHERE NOT (generation->'outputs') ? jsonb_build_array(f->>'object_type',f->>'object_id')::text) THEN
$changed$),
jsonb_build_array($previous$        IF affected<>jsonb_array_length(facts) THEN RAISE EXCEPTION 'role dirty fact write incomplete' USING ERRCODE='40001'; END IF;
$previous$,$changed$        IF affected<>jsonb_array_length(facts) THEN RAISE EXCEPTION 'role dirty fact write incomplete' USING ERRCODE='40001'; END IF;
        PERFORM kaname._authority_role_retention_queue_events_v1(generation,facts,sid);
$changed$)
)),
        ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070','47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8',jsonb_build_array(
jsonb_build_array($previous$ lifecycle_required jsonb:='{}';lifecycle_source jsonb;source_kind integer;
$previous$,$changed$ lifecycle_required jsonb:='{}';lifecycle_source jsonb;source_kind integer;role_root boolean;
$changed$),
jsonb_build_array($previous$ IF p_capture->'roots'='[]'::jsonb THEN RETURN p_certificate; END IF;
$previous$,$changed$ IF p_capture->'roots'='[]'::jsonb THEN RETURN p_certificate; END IF;
 role_root:=EXISTS(SELECT FROM jsonb_array_elements(p_capture->'roots') r WHERE r#>>'{state,2,root_type}'='iam.role');
$changed$),
jsonb_build_array($previous$ SELECT dotted,id,min(model) AS model,bool_or(lifecycle) AS lifecycle,
$previous$,$changed$ SELECT dotted,id,min(model) AS model,bool_or(lifecycle) AS lifecycle,bool_or(NOT lifecycle) AS output,
$changed$),
jsonb_build_array($previous$'dotted',dotted,'key',key,'lifecycle',lifecycle)$previous$,$changed$'dotted',dotted,'key',key,'lifecycle',lifecycle,'output',output)$changed$),
jsonb_build_array($previous$  value->>'dotted' AS dotted,value->>'id' AS id,(value->>'lifecycle')::boolean AS lifecycle
  FROM jsonb_array_elements(targets) LOOP
$previous$,$changed$  value->>'dotted' AS dotted,value->>'id' AS id,(value->>'lifecycle')::boolean AS lifecycle,(value->>'output')::boolean AS output
  FROM jsonb_array_elements(targets) LOOP
  IF role_root AND entry.output THEN
   source_kind:=CASE WHEN entry.dotted IN ('iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.accessBinding','iam.user') THEN 30 ELSE 2 END;
   lifecycle_source:=kaname._authority_resource_require_capture_v2(p_index,source_kind,entry.dotted,entry.id);
   work:=work+1;
   IF jsonb_array_length(lifecycle_source->'states')=0 THEN
    -- A deleted secondary output supplies no current scope of its own.
    p_certificate:=jsonb_set(p_certificate,'{global}','true'::jsonb);
   END IF;
  END IF;
$changed$)
)),
        ('authority_access_label_storage_valid_v1()','cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec','25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2',jsonb_build_array(
jsonb_build_array($previous$ ('_authority_role_retention_capture_v1(integer,text,text,integer)','73c2b1820d89c75c8c1dcea5578bff47d588f33acae77fafb9f4d1e38b97e931',false,'v'),$previous$,$changed$ ('_authority_role_retention_capture_v1(integer,text,text,integer)','cd626d84cd41a60d23626aae97f1e16c249eb54e2501a24e8273022f166f5701',false,'v'),
 ('_authority_role_retention_graph_v1(jsonb,jsonb,jsonb,jsonb,boolean,integer,integer,integer)','a5ec51165e7e9efe1ff3c337a595b099fc394f1937ac104eb22859fff009096a',false,'v'),
 ('_authority_role_retention_event_targets_v1(jsonb,jsonb,text)','ce0b4d2c6e06ebe31ba2f8d7510990326035222c94c8357f1ad58689e38af87c',false,'i'),
 ('_authority_role_retention_reserve_events_v1(jsonb,jsonb,text,oid,integer,integer)','6e333fd5a966ef32c5fdbd848c011ec0b9489ec140d2997fa67d1503ddc0dfb1',false,'v'),
 ('_authority_role_retention_queue_events_v1(jsonb,jsonb,text)','f381c97fbe08d1f73005292259b8a9633401f04b7b916f498b62cedeef002ee0',false,'v'),$changed$),
jsonb_build_array($previous$fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86$previous$,$changed$faf6c34b77d3752a86a142ffcf572e36133d15c4e0aeb661a3411e1d9210d0a7$changed$),
jsonb_build_array($previous$10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5$previous$,$changed$a3bf902233b719d61f0b2eb28e992fd9c627409ab04831c438bae591efc473a4$changed$),
jsonb_build_array($previous$05692a912b37fa7dd551b756465cbf47a6ab08a589623ab06b8b22aa91eea150$previous$,$changed$bcf2e75d6e27a41c27bbf8f181960b8cb4f7048c073abae477d1266fbc4b4dd5$changed$)
)),
        ('_authority_crud_storage_v3()','29686629e3cd1ee18aafcdc7ddbbcb1a93a7b1fb193ef3ded937c72d2fc42df0','3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b',$edits$[
 [
  "f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070",
  "47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8"
 ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','30667007e0aaac6b6d3c86afeb19181197bfab8a47a4013df562909cc7d6a6e6','ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f',$edits$[
 [
  "29686629e3cd1ee18aafcdc7ddbbcb1a93a7b1fb193ef3ded937c72d2fc42df0",
  "3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','6da46f01d3a6a2414fea66dc8c8fae5f714171498c0dd4815ba89ba65993bce6','b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631',$edits$[
 [
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec",
  "25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2"
 ],
 [
  "30667007e0aaac6b6d3c86afeb19181197bfab8a47a4013df562909cc7d6a6e6",
  "ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','4dacbb60c904b3d19407d82d87fec5288c83a5d2ebc2e29ae69b785f669a726a','c8ac65a0c5a1c064b79db23ecfa3af8f5dfd0feeed9b41c13d745c15622bcc0a',$edits$[
 [
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec",
  "25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2"
 ],
 [
  "29686629e3cd1ee18aafcdc7ddbbcb1a93a7b1fb193ef3ded937c72d2fc42df0",
  "3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b"
 ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','8fc75e6dbd178c92dd3b7b50a535bfcb34704f0c15181512358858eeacfb576d','a2b3aa255891d7f56d107a28a23eca4bf503094ad12394bf3a01b18184f737d0',$edits$[
 [
  "6da46f01d3a6a2414fea66dc8c8fae5f714171498c0dd4815ba89ba65993bce6",
  "b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631"
 ]
]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'role access label predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR pair IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,pair->>0,''))<>octet_length(pair->>0) THEN
                RAISE EXCEPTION 'role access label replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,pair->>0,pair->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$role_storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact f WHERE f.root_type='iam.role'
      AND (f.object_type,f.object_id) IS DISTINCT FROM ('iam_role',f.root_id)) THEN
        RAISE EXCEPTION 'complete pending secondary Role generations before rollback' USING ERRCODE='55000';
    END IF;
END;
$pending$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','a2b3aa255891d7f56d107a28a23eca4bf503094ad12394bf3a01b18184f737d0','8fc75e6dbd178c92dd3b7b50a535bfcb34704f0c15181512358858eeacfb576d',$edits$[
 [
  "b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631",
  "6da46f01d3a6a2414fea66dc8c8fae5f714171498c0dd4815ba89ba65993bce6"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','c8ac65a0c5a1c064b79db23ecfa3af8f5dfd0feeed9b41c13d745c15622bcc0a','4dacbb60c904b3d19407d82d87fec5288c83a5d2ebc2e29ae69b785f669a726a',$edits$[
 [
  "3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b",
  "29686629e3cd1ee18aafcdc7ddbbcb1a93a7b1fb193ef3ded937c72d2fc42df0"
 ],
 [
  "25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2",
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631','6da46f01d3a6a2414fea66dc8c8fae5f714171498c0dd4815ba89ba65993bce6',$edits$[
 [
  "ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f",
  "30667007e0aaac6b6d3c86afeb19181197bfab8a47a4013df562909cc7d6a6e6"
 ],
 [
  "25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2",
  "cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec"
 ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f','30667007e0aaac6b6d3c86afeb19181197bfab8a47a4013df562909cc7d6a6e6',$edits$[
 [
  "3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b",
  "29686629e3cd1ee18aafcdc7ddbbcb1a93a7b1fb193ef3ded937c72d2fc42df0"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b','29686629e3cd1ee18aafcdc7ddbbcb1a93a7b1fb193ef3ded937c72d2fc42df0',$edits$[
 [
  "47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8",
  "f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','25bb853c10381a3cae9fa629cc2f840071f88a1a12317e2a82e674322c7d3ea2','cb68cd45b637802e282ad5dc2bee15a6b02fde23666ad4efb97ff72372725eec',jsonb_build_array(
jsonb_build_array($previous$bcf2e75d6e27a41c27bbf8f181960b8cb4f7048c073abae477d1266fbc4b4dd5$previous$,$changed$05692a912b37fa7dd551b756465cbf47a6ab08a589623ab06b8b22aa91eea150$changed$),
jsonb_build_array($previous$a3bf902233b719d61f0b2eb28e992fd9c627409ab04831c438bae591efc473a4$previous$,$changed$10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5$changed$),
jsonb_build_array($previous$faf6c34b77d3752a86a142ffcf572e36133d15c4e0aeb661a3411e1d9210d0a7$previous$,$changed$fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86$changed$),
jsonb_build_array($previous$ ('_authority_role_retention_capture_v1(integer,text,text,integer)','cd626d84cd41a60d23626aae97f1e16c249eb54e2501a24e8273022f166f5701',false,'v'),
 ('_authority_role_retention_graph_v1(jsonb,jsonb,jsonb,jsonb,boolean,integer,integer,integer)','a5ec51165e7e9efe1ff3c337a595b099fc394f1937ac104eb22859fff009096a',false,'v'),
 ('_authority_role_retention_event_targets_v1(jsonb,jsonb,text)','ce0b4d2c6e06ebe31ba2f8d7510990326035222c94c8357f1ad58689e38af87c',false,'i'),
 ('_authority_role_retention_reserve_events_v1(jsonb,jsonb,text,oid,integer,integer)','6e333fd5a966ef32c5fdbd848c011ec0b9489ec140d2997fa67d1503ddc0dfb1',false,'v'),
 ('_authority_role_retention_queue_events_v1(jsonb,jsonb,text)','f381c97fbe08d1f73005292259b8a9633401f04b7b916f498b62cedeef002ee0',false,'v'),$previous$,$changed$ ('_authority_role_retention_capture_v1(integer,text,text,integer)','73c2b1820d89c75c8c1dcea5578bff47d588f33acae77fafb9f4d1e38b97e931',false,'v'),$changed$)
)),
        ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8','f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070',jsonb_build_array(
jsonb_build_array($previous$  value->>'dotted' AS dotted,value->>'id' AS id,(value->>'lifecycle')::boolean AS lifecycle,(value->>'output')::boolean AS output
  FROM jsonb_array_elements(targets) LOOP
  IF role_root AND entry.output THEN
   source_kind:=CASE WHEN entry.dotted IN ('iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.accessBinding','iam.user') THEN 30 ELSE 2 END;
   lifecycle_source:=kaname._authority_resource_require_capture_v2(p_index,source_kind,entry.dotted,entry.id);
   work:=work+1;
   IF jsonb_array_length(lifecycle_source->'states')=0 THEN
    -- A deleted secondary output supplies no current scope of its own.
    p_certificate:=jsonb_set(p_certificate,'{global}','true'::jsonb);
   END IF;
  END IF;
$previous$,$changed$  value->>'dotted' AS dotted,value->>'id' AS id,(value->>'lifecycle')::boolean AS lifecycle
  FROM jsonb_array_elements(targets) LOOP
$changed$),
jsonb_build_array($previous$'dotted',dotted,'key',key,'lifecycle',lifecycle,'output',output)$previous$,$changed$'dotted',dotted,'key',key,'lifecycle',lifecycle)$changed$),
jsonb_build_array($previous$ SELECT dotted,id,min(model) AS model,bool_or(lifecycle) AS lifecycle,bool_or(NOT lifecycle) AS output,
$previous$,$changed$ SELECT dotted,id,min(model) AS model,bool_or(lifecycle) AS lifecycle,
$changed$),
jsonb_build_array($previous$ IF p_capture->'roots'='[]'::jsonb THEN RETURN p_certificate; END IF;
 role_root:=EXISTS(SELECT FROM jsonb_array_elements(p_capture->'roots') r WHERE r#>>'{state,2,root_type}'='iam.role');
$previous$,$changed$ IF p_capture->'roots'='[]'::jsonb THEN RETURN p_certificate; END IF;
$changed$),
jsonb_build_array($previous$ lifecycle_required jsonb:='{}';lifecycle_source jsonb;source_kind integer;role_root boolean;
$previous$,$changed$ lifecycle_required jsonb:='{}';lifecycle_source jsonb;source_kind integer;
$changed$)
)),
        ('_authority_role_retention_publish_v1(jsonb,jsonb,jsonb,timestamptz)','bcf2e75d6e27a41c27bbf8f181960b8cb4f7048c073abae477d1266fbc4b4dd5','05692a912b37fa7dd551b756465cbf47a6ab08a589623ab06b8b22aa91eea150',jsonb_build_array(
jsonb_build_array($previous$        IF affected<>jsonb_array_length(facts) THEN RAISE EXCEPTION 'role dirty fact write incomplete' USING ERRCODE='40001'; END IF;
        PERFORM kaname._authority_role_retention_queue_events_v1(generation,facts,sid);
$previous$,$changed$        IF affected<>jsonb_array_length(facts) THEN RAISE EXCEPTION 'role dirty fact write incomplete' USING ERRCODE='40001'; END IF;
$changed$),
jsonb_build_array($previous$    IF jsonb_typeof(facts) IS DISTINCT FROM 'array' OR jsonb_typeof(generation->'outputs') IS DISTINCT FROM 'object'
       OR EXISTS(SELECT FROM jsonb_array_elements(facts) f
           WHERE NOT (generation->'outputs') ? jsonb_build_array(f->>'object_type',f->>'object_id')::text) THEN
$previous$,$changed$    IF jsonb_typeof(facts) IS DISTINCT FROM 'array' OR EXISTS(SELECT FROM jsonb_array_elements(facts) f
       WHERE (f->>'object_type',f->>'object_id') IS DISTINCT FROM ('iam_role',sid)) THEN
$changed$)
)),
        ('authority_role_own_retention_verify_v1(jsonb,integer)','a3bf902233b719d61f0b2eb28e992fd9c627409ab04831c438bae591efc473a4','10de19ef0bed5d457207b1bcb911f2c8d73e83cd2fb5e1e47d23777fd9c63dd5',jsonb_build_array(
jsonb_build_array($previous$        'candidate_facts',packet->'candidate_facts','prior_facts',packet->'prior_facts','work',p_work-work,
        'outputs',packet->'outputs','member_events',packet->'member_events','events',packet->'events',
$previous$,$changed$        'candidate_facts',packet->'candidate_facts','prior_facts',packet->'prior_facts','work',p_work-work,
$changed$)
)),
        ('authority_role_own_retention_prepare_v1(integer,integer,integer)','faf6c34b77d3752a86a142ffcf572e36133d15c4e0aeb661a3411e1d9210d0a7','fad183675acd8b22ec27cec08eac5f544f143aa94dd5d91bf3addc2a937a9b86',jsonb_build_array(
jsonb_build_array($previous$        'old',previous,'new',expected,'candidate_facts',census->'candidate_facts','prior_generation',prior_generation,'prior_facts',prior_facts,
        'outputs',census->'outputs','member_events',census->'member_events','events',events->'events');
$previous$,$changed$        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
$changed$),
jsonb_build_array($previous$    used_rows:=used_rows+1+fact_count;used_reads:=used_reads+2;
    work:=used_rows+used_reads+fact_count;
    census:=kaname._authority_role_retention_graph_v1(previous,expected,catalog,prior_facts,rule_change,
        p_rows-used_rows,p_reads-used_reads,p_work-work);
    source_index:=census->'index';plan:=census->'plan';
    used_rows:=used_rows+(census->>'rows')::integer;used_reads:=used_reads+(census->>'reads')::integer;
    work:=work+(census->>'work')::integer;
    events:=kaname._authority_role_retention_reserve_events_v1(census,prior_facts,sid,(proof->>'invoker_oid')::oid,
        p_rows-used_rows,p_reads-used_reads);
    used_rows:=used_rows+(events->>'rows')::integer;used_reads:=used_reads+(events->>'reads')::integer;
    work:=work+(events->>'rows')::integer+(events->>'reads')::integer;
$previous$,$changed$    IF EXISTS(SELECT FROM jsonb_array_elements(prior_facts) f WHERE (f->>'object_type',f->>'object_id') IS DISTINCT FROM ('iam_role',sid)) THEN
        RETURN NULL;
    END IF;
    used_rows:=used_rows+1+fact_count;used_reads:=used_reads+2;
    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
$changed$),
jsonb_build_array($previous$ORDER BY f.object_type COLLATE "C",f.object_id COLLATE "C",f.relation COLLATE "C",f.subject COLLATE "C"$previous$,$changed$ORDER BY f.relation COLLATE "C",f.subject COLLATE "C"$changed$),
jsonb_build_array($previous$    IF used_reads+2>p_reads OR used_rows>=p_rows THEN RAISE EXCEPTION 'role retention carry budget exhausted' USING ERRCODE='54000'; END IF;
$previous$,$changed$    todo:=ARRAY[
        jsonb_build_array(30,'iam.role',sid,''),jsonb_build_array(23,'account',account_id,''),
        jsonb_build_array(6,'iam_role',sid,''),jsonb_build_array(25,'iam_role',sid,''),jsonb_build_array(26,'iam_role',sid,''),
        jsonb_build_array(27,'iam_role',sid,''),jsonb_build_array(28,'iam_role',sid,''),
        jsonb_build_array(21,'iam.role',sid,''),jsonb_build_array(22,'iam.role',sid,''),jsonb_build_array(35,'iam_role',sid,'')];
    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
    IF rule_change THEN
        todo:=todo||ARRAY[jsonb_build_array(12,'role',sid,''),jsonb_build_array(13,'role',sid,'')];
    END IF;
    WHILE item<=cardinality(todo) LOOP
        k:=todo[item];item:=item+1;kind:=(k->>0)::integer;
        IF source_index ? k::text THEN CONTINUE; END IF;
        IF cardinality(todo)>4096 OR used_rows>p_rows OR used_reads>=p_reads THEN
            RAISE EXCEPTION 'role retention capture budget exhausted' USING ERRCODE='54000';
        END IF;
        source:=kaname._authority_role_retention_capture_v1(kind,k->>1,k->>2,p_rows-used_rows);
        source_index:=source_index||jsonb_build_object(k::text,source);
        used_rows:=used_rows+jsonb_array_length(source->'states');used_reads:=used_reads+1;
        IF kind IN (21,22,35) THEN
            FOR state IN SELECT value FROM jsonb_array_elements(source->'states') LOOP
                holder_id:=state->2->>'binding_id';
                IF coalesce(holder_id,'')='' THEN RAISE EXCEPTION 'role retention holder absent' USING ERRCODE='42501'; END IF;
                k:=jsonb_build_array(8,'binding',holder_id,'');
                IF NOT source_index ? k::text AND NOT k=ANY(todo) THEN todo:=array_append(todo,k); END IF;
            END LOOP;
        ELSIF kind=8 THEN
            IF jsonb_array_length(source->'states')<>1 THEN RAISE EXCEPTION 'role retention binding changed' USING ERRCODE='40001'; END IF;
            FOR kind IN 9..11 LOOP todo:=array_append(todo,jsonb_build_array(kind,'binding',k->>2,'')); END LOOP;
            IF nullif(source#>>'{states,0,2,role_id}','') IS NOT NULL THEN
                data:=source#>'{states,0,2,role_id}';
                todo:=todo||ARRAY[jsonb_build_array(12,'role',data,''),jsonb_build_array(13,'role',data,'')];
            END IF;
        END IF;
        IF octet_length(source_index::text)>33554432 THEN
            RAISE EXCEPTION 'role retention source byte budget exhausted' USING ERRCODE='54000';
        END IF;
    END LOOP;
    IF source_index#>ARRAY[jsonb_build_array(30,'iam.role',sid,'')::text,'states','0','2'] IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'role retention physical role changed' USING ERRCODE='40001';
    END IF;
    members:=kaname._authority_resource_require_capture_v2(source_index,22,'iam.role',sid)->'states';
    output_ledger:=kaname._authority_resource_require_capture_v2(source_index,35,'iam_role',sid)->'states';
    IF members IS DISTINCT FROM output_ledger OR EXISTS(SELECT FROM jsonb_array_elements(members) l WHERE
        l#>>'{2,source}' IS DISTINCT FROM 'member' OR l#>>'{2,object}' IS DISTINCT FROM 'iam_role:'||sid
        OR l#>>'{2,member_object_type}' IS DISTINCT FROM 'iam.role' OR l#>>'{2,member_object_id}' IS DISTINCT FROM sid) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_object_agg(jsonb_build_array(l#>>'{2,relation}',CASE WHEN l#>>'{2,fga_user}'='user:*'
        THEN 'system_class:authenticated' ELSE l#>>'{2,fga_user}' END)::text,true),'{}')
      INTO ledger_keys FROM jsonb_array_elements(members) l;
    source:=kaname._authority_resource_require_capture_v2(source_index,6,'iam_role',sid);
    IF EXISTS(SELECT FROM jsonb_array_elements(source->'states') s WHERE
       (s#>>'{2,relation}',s#>>'{2,subject}') IS DISTINCT FROM ('account','account:'||(previous->>'account_id'))
       AND NOT ledger_keys ? jsonb_build_array(s#>>'{2,relation}',s#>>'{2,subject}')::text) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('object_type','iam_role','object_id',sid,'relation',s#>>'{2,relation}',
        'subject',s#>>'{2,subject}') ORDER BY (s#>>'{2,relation}') COLLATE "C",(s#>>'{2,subject}') COLLATE "C"),'[]')
      INTO protected_facts FROM jsonb_array_elements(source->'states') s
      WHERE ledger_keys ? jsonb_build_array(s#>>'{2,relation}',s#>>'{2,subject}')::text
        AND (s#>>'{2,relation}',s#>>'{2,subject}') IS DISTINCT FROM ('account','account:'||(previous->>'account_id'));

    graph:=kaname._authority_resource_object_graph_v2(source_index,'iam.role','iam_role',sid);
    source:=kaname._authority_resource_projection_v2(source_index,'iam.role',sid);
    IF source->'present' IS DISTINCT FROM 'true'::jsonb OR source->'projection' IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'role retention projection differs' USING ERRCODE='42501';
    END IF;
    needed:=(graph->'required')||(source->'required');
    source:=jsonb_set(source,'{projection}',expected)||jsonb_build_object('ancestors','[]'::jsonb);
    FOR holder_id IN SELECT DISTINCT l#>>'{2,binding_id}' FROM jsonb_array_elements(members) l LOOP
        coordinate:=jsonb_build_array(holder_id,'iam.role',sid)::text;
        coordinates:=coordinates||jsonb_build_object(coordinate,source);
    END LOOP;
    plan:=jsonb_build_object('required',needed,'bindings',graph->'bindings','coordinates',coordinates,
        'graphs',jsonb_build_object(jsonb_build_array('iam_role',sid)::text,
            graph||jsonb_build_object('object_type','iam.role','model_type','iam_role','object_id',sid)));

    IF used_reads+2>p_reads OR used_rows>=p_rows THEN RAISE EXCEPTION 'role retention carry budget exhausted' USING ERRCODE='54000'; END IF;
$changed$),
jsonb_build_array($previous$    LOCK TABLE ONLY kaname.groups,ONLY kaname.service_accounts,ONLY kaname.users,ONLY kaname.memberships,
        ONLY kaname.resource_mirror,ONLY kaname.resource_registration_scope,ONLY kaname.cluster_admin_grants IN SHARE MODE NOWAIT;
$previous$,$changed$    IF rule_change THEN
        IF used_rows>=p_rows OR used_reads+2>p_reads THEN
            RAISE EXCEPTION 'role retention secondary source budget exhausted' USING ERRCODE='54000';
        END IF;
        IF EXISTS(SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.access_binding_emitted_tuples l ON l.binding_id=b.id
          WHERE b.role_id=sid AND l.source='member' AND (l.object,l.member_object_type,l.member_object_id)
            IS DISTINCT FROM ('iam_role:'||sid,'iam.role',sid)) THEN
            RETURN NULL;
        END IF;
        used_rows:=used_rows+1;used_reads:=used_reads+2;
    END IF;
$changed$),
jsonb_build_array($previous$    IF NOT rule_change AND cmd#>'{own_label_retention,safe}'='true'::jsonb THEN RETURN NULL; END IF;
    PERFORM kaname._authority_role_gen1_scope_v1(previous,true);
$previous$,$changed$    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
    account_id:=scope#>>'{account,2,id}';project_id:=scope#>>'{project,2,id}';
$changed$),
jsonb_build_array($previous$    IF jsonb_typeof(cmd->'own_label_receipt') IS DISTINCT FROM 'object'
       OR (cmd#>'{own_label_retention,safe}'='true'::jsonb AND cmd#>'{request,rules}' IS DISTINCT FROM 'true'::jsonb) THEN
$previous$,$changed$    IF cmd#>'{own_label_retention,safe}'='true'::jsonb OR jsonb_typeof(cmd->'own_label_receipt') IS DISTINCT FROM 'object' THEN
$changed$),
jsonb_build_array($previous$    expected jsonb; previous jsonb; sid text:=cmd->>'id'; bundle record; catalog jsonb;
    source_index jsonb; packet jsonb; census jsonb; plan jsonb; inputs jsonb; data jsonb; events jsonb;
$previous$,$changed$    expected jsonb; previous jsonb; state jsonb; scope jsonb; sid text:=cmd->>'id';
    account_id text; project_id text; bundle record; catalog jsonb;
    source_index jsonb:='{}'; packet jsonb; graph jsonb; plan jsonb; inputs jsonb;
    source jsonb; data jsonb; k jsonb; kind integer; members jsonb; output_ledger jsonb;
    todo jsonb[]; item integer:=1; holder_id text; coordinate text;
    coordinates jsonb:='{}'; needed jsonb; protected_facts jsonb; ledger_keys jsonb;
$changed$)
)),
        ('_authority_role_retention_capture_v1(integer,text,text,integer)','cd626d84cd41a60d23626aae97f1e16c249eb54e2501a24e8273022f166f5701','73c2b1820d89c75c8c1dcea5578bff47d588f33acae77fafb9f4d1e38b97e931',jsonb_build_array(
jsonb_build_array($previous$        WHEN 30 THEN
          table_name:=CASE p_type
            WHEN 'iam.account' THEN 'accounts' WHEN 'iam.project' THEN 'projects' WHEN 'iam.role' THEN 'roles'
            WHEN 'iam.group' THEN 'groups' WHEN 'iam.serviceAccount' THEN 'service_accounts' WHEN 'iam.user' THEN 'users'
            WHEN 'iam.accessBinding' THEN 'access_bindings' END;
          IF table_name IS NULL THEN RAISE EXCEPTION 'role retention native source type differs' USING ERRCODE='42501'; END IF;
          predicate:='r.id=$2';
        WHEN 31 THEN table_name:='memberships'; predicate:='r.user_id=$2';
        WHEN 35 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.object=$1::text||'':''||$2::text';
        WHEN 36 THEN table_name:='cluster_admin_grants'; predicate:='r.cluster_id=$2';
$previous$,$changed$        WHEN 35 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.object=$1::text||'':''||$2::text';
$changed$),
jsonb_build_array($previous$        WHEN 12 THEN table_name:='roles'; predicate:='r.id=$2';
        WHEN 13 THEN table_name:='role_rule_selectors'; predicate:='r.role_id=$2';
        WHEN 18 THEN table_name:='access_bindings'; predicate:='r.role_id=$2';
$previous$,$changed$        WHEN 12,30 THEN table_name:='roles'; predicate:='r.id=$2';
        WHEN 13 THEN table_name:='role_rule_selectors'; predicate:='r.role_id=$2';
$changed$),
jsonb_build_array($previous$        WHEN 1 THEN table_name:='projects'; predicate:='r.id=$2';
        WHEN 2 THEN table_name:='resource_mirror'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 3 THEN table_name:='resource_parent_edge'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 4 THEN table_name:='resource_registration_scope'; predicate:='r.object_type=$1 AND r.object_id=$2';
$previous$,$changed$        WHEN 1 THEN table_name:='projects'; predicate:='r.id=$2';
$changed$)
))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'role access label predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR pair IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,pair->>0,''))<>octet_length(pair->>0) THEN
                RAISE EXCEPTION 'role access label replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,pair->>0,pair->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$role_storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_role_retention_queue_events_v1(jsonb,jsonb,text);
DROP FUNCTION kaname._authority_role_retention_reserve_events_v1(jsonb,jsonb,text,oid,integer,integer);
DROP FUNCTION kaname._authority_role_retention_event_targets_v1(jsonb,jsonb,text);
DROP FUNCTION kaname._authority_role_retention_graph_v1(jsonb,jsonb,jsonb,jsonb,boolean,integer,integer,integer);
