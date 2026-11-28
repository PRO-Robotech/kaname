-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- A larger positive map preserves every old positive label predicate. A
-- non-monotone update is safe here only when there is no materialized role
-- output that a later generation would need to withdraw.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_label_retention_hold_v1(p_old jsonb,p_new jsonb,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $retain$
DECLARE
    sid text:=p_old->>'id';
    supported boolean;
    used_rows integer:=8;
    used_reads integer:=8;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
        RAISE EXCEPTION 'role access label retention requires READ COMMITTED' USING ERRCODE='25001';
    END IF;
    IF p_old->'id' IS DISTINCT FROM p_new->'id' OR coalesce(sid,'') COLLATE "C" !~ '^rol[a-zA-Z0-9_-]{1,61}$'
       OR kaname.access_labels_valid_v1(p_old->'access_labels') IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(p_new->'access_labels') IS DISTINCT FROM true
       OR kaname.labels_valid(p_old->'labels') IS DISTINCT FROM true
       OR kaname.labels_valid(p_new->'labels') IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label retention images differ' USING ERRCODE='42501';
    END IF;
    IF (p_old->'access_labels'=p_new->'access_labels' AND p_old->'labels'=p_new->'labels')
       OR (p_new->'access_labels' @> (p_old->'access_labels') AND p_new->'labels' @> (p_old->'labels')
           AND p_old->'rules'=p_new->'rules') THEN
        RETURN jsonb_build_object('safe',true,'rows',0,'reads',0);
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
    END IF;
    LOCK TABLE ONLY kaname.resource_parent_edge,ONLY kaname.access_binding_target_members,
        ONLY kaname.access_binding_emitted_tuples,ONLY kaname.relation_fact,
        ONLY kaname.authority_access_label_dirty_root,ONLY kaname.authority_access_label_dirty_fact IN SHARE MODE NOWAIT;
    SELECT NOT (
        EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid)
        OR EXISTS(SELECT FROM ONLY kaname.access_binding_target_members WHERE object_type='iam.role' AND object_id=sid)
        OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE member_object_type='iam.role' AND member_object_id=sid)
        OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE object='iam_role:'||sid AND source='member')
        OR EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_role' AND object_id=sid
            AND (relation,subject) IS DISTINCT FROM ('account','account:'||(p_old->>'account_id')))
        OR EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role' AND root_id=sid)
        OR EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact WHERE object_type='iam_role' AND object_id=sid)
    ) INTO supported;
    RETURN jsonb_build_object('safe',supported,'rows',used_rows,'reads',used_reads);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'role access label retention sources are busy' USING ERRCODE='40001';
END;
$retain$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_label_update_origin_v1(p_old jsonb,p_new jsonb,p_xmin text,p_ctid text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; program jsonb; command jsonb; expected jsonb; gen1 boolean;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    expected:=command->'own_label_update';
    gen1:=proof->>'writer_contract'='1';
    IF proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR coalesce(proof->>'writer_contract','') NOT IN ('1','2')
       OR proof->>'purpose' IS DISTINCT FROM (CASE WHEN gen1 THEN 'participant' ELSE 'decision' END)
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text
       OR kaname._authority_role_actor_login_current_v1() IS NULL
       OR program->>'family' IS DISTINCT FROM 'role' OR program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR program->>'decision_at' IS NULL OR program->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
       OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array'
       OR command->>'kind' IS DISTINCT FROM (CASE WHEN gen1 THEN 'role.gen1.mutation' ELSE 'role.mutation' END)
       OR (gen1 AND command->>'mode' IS DISTINCT FROM 'role.gen1.executing')
       OR command#>'{request,create}' IS DISTINCT FROM 'false'::jsonb
       OR (command#>'{request,mask}' ? 'access_labels') IS DISTINCT FROM true
       OR command#>'{own_label_retention,safe}' IS DISTINCT FROM 'true'::jsonb
       OR expected IS DISTINCT FROM jsonb_build_object('old',p_old,'new',p_new,'xmin',p_xmin,'ctid',p_ctid)
       OR expected#>'{new,access_labels}' IS DISTINCT FROM command#>'{own_label_receipt,new_labels}'
       OR expected#>'{new,access_labels}' IS DISTINCT FROM command#>'{request,role,access_labels}' THEN
        RAISE EXCEPTION 'protected role update requires its held command' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s SET frozen=s.frozen-'own_label_update'
      WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen=command
        AND (NOT gen1 OR s.frozen_mode='role.gen1.executing');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected role update receipt already consumed' USING ERRCODE='42501';
    END IF;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_own_label_full_update_v1(p_program jsonb,p_budget jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $update$
DECLARE
    proof jsonb;
    command jsonb:=p_program->'frozen';
    at_time timestamptz:=(p_program->>'decision_at')::timestamptz;
    expected jsonb:=command#>'{own_label_rows,new}';
    previous jsonb:=command#>'{own_label_rows,old}';
    v_xmin text;
    v_ctid text;
    actual jsonb;
    r kaname.roles;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    IF (proof->>'kind',proof->>'purpose',proof->>'writer_contract',proof->>'mode',proof->>'consumer_finalized')
       IS DISTINCT FROM ('role','decision','2','global','true')
       OR kaname._authority_role_actor_login_current_v1()->>'invoker_oid' IS DISTINCT FROM proof->>'invoker_oid'
       OR p_program->>'family' IS DISTINCT FROM 'role' OR p_program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR at_time IS NULL OR at_time IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR NOT coalesce(at_time>(p_program->>'staged_decision_at')::timestamptz,false)
       OR command->>'kind' IS DISTINCT FROM 'role.mutation' OR command->'create' IS DISTINCT FROM 'false'::jsonb
       OR command ? 'selector_move' OR command ? 'own_label_update'
       OR (command->>'mode'='access_label_transition' AND NOT command ? 'access_label_method_authorized')
       OR (command#>'{request,mask}' ? 'access_labels') IS DISTINCT FROM true
       OR jsonb_typeof(previous) IS DISTINCT FROM 'object' OR jsonb_typeof(expected) IS DISTINCT FROM 'object'
       OR previous->'id' IS DISTINCT FROM command->'id' OR expected->'id' IS DISTINCT FROM command->'id'
       OR expected->'access_labels' IS DISTINCT FROM command#>'{request,role,access_labels}'
       OR NOT has_table_privilege((proof->>'invoker_oid')::oid,'kaname.roles','UPDATE') THEN
        RAISE EXCEPTION 'protected role update requires its submitted FULL program' USING ERRCODE='42501';
    END IF;
    IF jsonb_typeof(p_budget) IS DISTINCT FROM 'object' OR p_budget-ARRAY['rows','reads']<>'{}'::jsonb
       OR jsonb_typeof(p_budget->'rows') IS DISTINCT FROM 'number'
       OR jsonb_typeof(p_budget->'reads') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'role access label final budget required' USING ERRCODE='54000';
    END IF;
    SELECT t.xmin::text,t.ctid::text,to_jsonb(t) INTO v_xmin,v_ctid,actual
      FROM ONLY kaname.roles t WHERE t.id=command->>'id';
    IF v_xmin IS DISTINCT FROM command#>>'{request,version}' OR actual IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'Role was modified concurrently, retry' USING ERRCODE='P0001',CONSTRAINT='role_gen1_stale_version';
    END IF;
    PERFORM kaname._authority_role_own_access_label_require_v1(command->'own_label_receipt',command->'own_label_actor',
        previous,expected,at_time,(p_budget->>'rows')::integer,(p_budget->>'reads')::integer);
    IF command#>'{own_label_retention,safe}' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION 'role access label update requires materialized grant retention'
          USING ERRCODE='42501',CONSTRAINT='role_own_access_label_retention';
    END IF;
    IF previous=expected THEN RETURN; END IF;
    IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_sequence_effects e
      WHERE e.ordinal=1 AND e.nonce=(proof->>'nonce')::uuid AND e.selected
        AND NOT (e.registered OR e.claimed OR e.consumed)
        AND e.table_name='resource_journal' AND e.origin->>'table'='roles' AND e.origin->>'operation'='UPDATE'
        AND e.origin->'old'=previous AND e.origin->'new'=expected) THEN
        RAISE EXCEPTION 'protected FULL role update differs from the root slot' USING ERRCODE='42501';
    END IF;
    IF previous->'access_labels' IS DISTINCT FROM expected->'access_labels' THEN
        UPDATE ONLY pg_temp.kaname_authority_sequence_program s
          SET frozen=s.frozen||jsonb_build_object('own_label_update',
            jsonb_build_object('old',previous,'new',expected-'is_system','xmin',v_xmin,'ctid',v_ctid))
          WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen=command;
        IF NOT FOUND THEN RAISE EXCEPTION 'protected FULL role root program changed' USING ERRCODE='40001'; END IF;
    END IF;
    r:=jsonb_populate_record(NULL::kaname.roles,expected);
    UPDATE ONLY kaname.roles t SET name=r.name,description=r.description,rules=r.rules,permissions=r.permissions,
        labels=r.labels,access_labels=r.access_labels,updated_at=r.updated_at
      WHERE t.id=r.id AND t.xmin::text=v_xmin AND t.ctid::text=v_ctid AND to_jsonb(t)=previous
      RETURNING to_jsonb(t) INTO STRICT actual;
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected FULL role UPDATE differs from held NEW' USING ERRCODE='40001';
    END IF;
END;
$update$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)'::regprocedure,
        'kaname._authority_role_own_label_update_origin_v1(jsonb,jsonb,text,text)'::regprocedure,
        'kaname._authority_role_own_label_full_update_v1(jsonb,jsonb)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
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
        ('_authority_role_gen1_refs_v1(jsonb,jsonb)','985d092d29f53535fe3d9e2fb338f104373a93223de1c469a41e3c7599496592','6d6053bb6e412499e66b24d81a28aed65185cd2003f95c79ff611c181037d92b',$edits$[
 [
  "OR (r ? 'access_labels' AND (p_request->'create' IS DISTINCT FROM 'true'::jsonb\n          OR kaname.access_labels_valid_v1(r->'access_labels') IS DISTINCT FROM true\n          OR r->'access_labels'='{}'::jsonb))",
  "OR (r ? 'access_labels' AND (kaname.access_labels_valid_v1(r->'access_labels') IS DISTINCT FROM true\n          OR (p_request->'create'='true'::jsonb AND r->'access_labels'='{}'::jsonb)))\n      OR (p_request->'create'='false'::jsonb AND\n          ((p_request->'mask' ? 'access_labels') IS DISTINCT FROM (r ? 'access_labels')))"
 ],
 [
  "m.field#>>'{}' NOT IN ('name','description','rules','permissions','labels')",
  "m.field#>>'{}' NOT IN ('name','description','rules','permissions','labels','access_labels')"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_row_image_v1(jsonb,jsonb,timestamptz)','a26b59afef7d690bfcc0064cd4ba47f561cddb3e0b7398246fb13f28a293325a','9673ac087c1ce8f7edbf9f773d03c29283218e46329c83823b6ff5432aaf12aa',$edits$[
 [
  "field NOT IN ('name','description','rules','permissions','labels')",
  "field NOT IN ('name','description','rules','permissions','labels','access_labels')"
 ],
 [
  "    RETURN result||jsonb_build_object('updated_at'",
  "    IF mask ? 'access_labels' AND p_request->'rules'='false' AND result=p_old THEN RETURN p_old; END IF;\n    RETURN result||jsonb_build_object('updated_at'"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)','af3cecba304a88463750dfb137bf1fc47c22e2cee3a8f3c2ce73b33c144b3440','f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529',$edits$[
 [
  "ARRAY['name','description','rules','labels']",
  "ARRAY['name','description','rules','labels','access_labels']"
 ],
 [
  "need_reconcile:=creation OR fields ? 'labels';",
  "need_reconcile:=creation OR fields ?| ARRAY['labels','access_labels'];"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer)','654a918f01ceea4dd2068d9f40eade1d08035e12c91f0ca6d92e3d0cce64fa6d','22503da77338aac7ec4c912416f31077407a5994547d13411272a5d538952759',$edits$[
 [
  "field_name NOT IN ('name','description','rules','permissions','labels')",
  "field_name NOT IN ('name','description','rules','permissions','labels','access_labels')"
 ],
 [
  "  IF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;",
  "  IF mask ? 'access_labels' AND NOT promote AND old_role=new_role THEN\n   root_stamp:=(old_role->>'updated_at')::timestamptz;\n  ELSIF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;"
 ],
 [
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN",
  " IF (creation AND new_role->'access_labels'<>'{}'::jsonb) OR (NOT creation AND mask ? 'access_labels') THEN"
 ],
 [
  "  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(",
  "  IF NOT creation THEN\n   own_label_retention:=kaname._authority_role_own_label_retention_hold_v1(old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+2+(own_label_retention->>'rows')::integer;\n   reads:=reads+2+(own_label_retention->>'reads')::integer;\n  END IF;\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1("
 ],
 [
  "own_label_receipt jsonb;",
  "own_label_receipt jsonb; own_label_retention jsonb;"
 ],
 [
  "'own_label_receipt',own_label_receipt",
  "'own_label_receipt',own_label_receipt,'own_label_retention',own_label_retention"
 ]
]$edits$::jsonb),
        ('_authority_role_move_sequence_prepare_v1(jsonb,jsonb,jsonb,integer,integer)','a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905','0b45a430477de9be41f1d44a5392b37de62b7240d3f3e4de6b8969f2646da5c2',$edits$[
 [
  "field_name NOT IN ('name','description','rules','permissions','labels')",
  "field_name NOT IN ('name','description','rules','permissions','labels','access_labels')"
 ],
 [
  "  IF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;",
  "  IF mask ? 'access_labels' AND NOT promote AND old_role=new_role THEN\n   root_stamp:=(old_role->>'updated_at')::timestamptz;\n  ELSIF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;"
 ],
 [
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN",
  " IF (creation AND new_role->'access_labels'<>'{}'::jsonb) OR (NOT creation AND mask ? 'access_labels') THEN"
 ],
 [
  "  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(",
  "  IF NOT creation THEN\n   own_label_retention:=kaname._authority_role_own_label_retention_hold_v1(old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+2+(own_label_retention->>'rows')::integer;\n   reads:=reads+2+(own_label_retention->>'reads')::integer;\n  END IF;\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1("
 ],
 [
  "own_label_receipt jsonb;",
  "own_label_receipt jsonb;own_label_retention jsonb;"
 ],
 [
  " OR (proposed ? 'access_labels' AND (NOT creation OR proposed->'access_labels'='{}'::jsonb\n     OR kaname.access_labels_valid_v1(proposed->'access_labels') IS DISTINCT FROM true))",
  " OR (proposed ? 'access_labels' AND ((creation AND proposed->'access_labels'='{}'::jsonb)\n     OR kaname.access_labels_valid_v1(proposed->'access_labels') IS DISTINCT FROM true))\n OR (NOT creation AND ((mask ? 'access_labels') IS DISTINCT FROM (proposed ? 'access_labels')))"
 ],
 [
  "  -- The protected INSERT waits on the role ID and unique name before opening\n  -- the final clock. The row itself remains absent while Grant is decided.\n  BEGIN\n   LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;\n  EXCEPTION WHEN lock_not_available THEN\n   RAISE EXCEPTION 'protected Role.Create root is busy' USING ERRCODE='40001';\n  END;",
  "  IF creation OR old_role->'name' IS DISTINCT FROM new_role->'name' THEN\n   BEGIN\n    LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;\n   EXCEPTION WHEN lock_not_available THEN\n    RAISE EXCEPTION 'protected role name reservation is busy' USING ERRCODE='40001';\n   END;\n  END IF;"
 ],
 [
  "access_label_frozen:=access_label_frozen||jsonb_build_object('own_label_receipt',own_label_receipt,'own_label_actor',own_label_actor);",
  "access_label_frozen:=access_label_frozen||jsonb_build_object('own_label_receipt',own_label_receipt,\n   'own_label_actor',own_label_actor,'own_label_retention',own_label_retention,\n   'own_label_rows',CASE WHEN NOT creation THEN jsonb_build_object('old',old_role,'new',new_role) END);"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','c02eea92d884eddefdcc36cb24e5d8ee75ab9593faa8860f1b83fe5d372b7221','556df7fb5a0051830ec9bb04d1f4f43d72b654c0caeb0121a39c2126e25d9fe0',$edits$[
 [
  "    apply_budget jsonb:=p_request->'_apply_budget';",
  "    apply_budget jsonb:=p_request->'_apply_budget';\n    previous jsonb; own_update jsonb; v_xmin text; v_ctid text;"
 ],
 [
  "    IF creation AND expected->'access_labels'<>'{}'::jsonb THEN",
  "    IF p_request#>'{role,access_labels}' IS NOT NULL THEN\n        previous:=nullif(decision#>'{row,old}','null'::jsonb);"
 ],
 [
  "PERFORM kaname._authority_role_own_access_label_require_v1(sealed->'own_label_receipt',p_actor,NULL,expected,p_at,\n            (apply_budget->>'rows')::integer,(apply_budget->>'reads')::integer);",
  "PERFORM kaname._authority_role_own_access_label_require_v1(sealed->'own_label_receipt',p_actor,previous,expected,p_at,\n            (apply_budget->>'rows')::integer,(apply_budget->>'reads')::integer);\n        IF NOT creation AND sealed#>'{own_label_retention,safe}' IS DISTINCT FROM 'true'::jsonb THEN\n            RAISE EXCEPTION 'role access label update requires materialized grant retention'\n              USING ERRCODE='42501',CONSTRAINT='role_own_access_label_retention';\n        END IF;\n        IF NOT creation AND previous->'access_labels' IS DISTINCT FROM expected->'access_labels' THEN\n            SELECT t.xmin::text,t.ctid::text INTO STRICT v_xmin,v_ctid FROM ONLY kaname.roles t\n              WHERE t.id=row_id AND to_jsonb(t)=previous;\n            own_update:=jsonb_build_object('old',previous,'new',expected-'is_system','xmin',v_xmin,'ctid',v_ctid);\n        END IF;"
 ],
 [
  "'own_label_insert',CASE WHEN creation AND expected->'access_labels'<>'{}'::jsonb THEN expected-'is_system' END),",
  "'own_label_insert',CASE WHEN creation AND expected->'access_labels'<>'{}'::jsonb THEN expected-'is_system' END,\n      'own_label_update',own_update),"
 ],
 [
  "    ELSE\n        UPDATE ONLY kaname.roles t SET name=r.name,description=r.description,rules=r.rules,permissions=r.permissions,labels=r.labels,updated_at=r.updated_at",
  "    ELSIF previous=expected THEN\n        actual:=previous;\n    ELSE\n        UPDATE ONLY kaname.roles t SET name=r.name,description=r.description,rules=r.rules,permissions=r.permissions,\n          labels=r.labels,access_labels=r.access_labels,updated_at=r.updated_at"
 ],
 [
  "SET frozen=(s.frozen-'own_label_insert')||jsonb_build_object('mode','authorize')",
  "SET frozen=(s.frozen-ARRAY['own_label_insert','own_label_update'])||jsonb_build_object('mode','authorize')"
 ]
]$edits$::jsonb),
        ('authority_role_sequence_stamp_v3(jsonb)','59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b','788483722995c676937cf163669f25aaea2f3f8800577c7713da7b43a2cbf616',$edits$[
 [
  "  PERFORM kaname._authority_role_own_label_full_insert_v1(program,apply_budget);",
  "  IF p_input->'create'='true' THEN\n   PERFORM kaname._authority_role_own_label_full_insert_v1(program,apply_budget);\n  ELSE\n   PERFORM kaname._authority_role_own_label_full_update_v1(program,apply_budget);\n  END IF;"
 ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd','e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2',$edits$[
 [
  " IF NEW.access_labels IS NOT DISTINCT FROM OLD.access_labels THEN RETURN NEW;END IF;",
  " IF NEW.access_labels IS NOT DISTINCT FROM OLD.access_labels THEN RETURN NEW;END IF;\n IF TG_RELID='kaname.roles'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n  AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n  PERFORM kaname._authority_role_own_label_update_origin_v1(to_jsonb(OLD),to_jsonb(NEW)-'is_system',OLD.xmin::text,OLD.ctid::text);\n  RETURN NEW;\n END IF;"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58','1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5',$edits$[
 [
  " ('access_labels_immutable_v1()','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd',false,'v'),",
  " ('access_labels_immutable_v1()','e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2',false,'v'),\n ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','a31691ae9d6b093191c08790d6361e58744f4bd7c52750c3350373514b2e1634',false,'v'),\n ('_authority_role_own_label_update_origin_v1(jsonb,jsonb,text,text)','271c95a36bd9ad75f48b2245beda5904ed54be9b9ec3020478836b67a30c7963',false,'v'),\n ('_authority_role_own_label_full_update_v1(jsonb,jsonb)','d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102',false,'v'),"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638','8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90',
         $cascade_edits$[
 [
  "a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905",
  "0b45a430477de9be41f1d44a5392b37de62b7240d3f3e4de6b8969f2646da5c2"
 ],
 [
  "59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b",
  "788483722995c676937cf163669f25aaea2f3f8800577c7713da7b43a2cbf616"
 ],
 [
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd",
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a','44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546',
         $cascade_edits$[
 [
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638",
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','72e7972b3b02131f358611bfedd9e99021d980a9548c479c7b3dca51f4e9fe88','d0e60e51b56c1f03d80743a8a5773bc2ad3c9ff6a014f8bac7d636db093d0e68',
         $cascade_edits$[
 [
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd",
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2"
 ],
 [
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58",
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5"
 ],
 [
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638",
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90"
 ],
 [
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a",
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807','bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700',
         $cascade_edits$[
 [
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58",
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5"
 ],
 [
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a",
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','3ac531401387132437ca07ffb14fdd57c6c511ef79aaf44a63b55d4916c80680','08d2c61d71e141c3fa1ee325e3211544bf5c90d5130076241acdb278039dc93b',
         $cascade_edits$[
 [
  "9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807",
  "bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700"
 ]
]$cascade_edits$::jsonb)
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
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','08d2c61d71e141c3fa1ee325e3211544bf5c90d5130076241acdb278039dc93b','3ac531401387132437ca07ffb14fdd57c6c511ef79aaf44a63b55d4916c80680',
         $cascade_edits$[
 [
  "bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700",
  "9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700','9cfed95372d11395c9f87942693fa4b257c6135b012139346c26430384454807',
         $cascade_edits$[
 [
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546",
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a"
 ],
 [
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5",
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','d0e60e51b56c1f03d80743a8a5773bc2ad3c9ff6a014f8bac7d636db093d0e68','72e7972b3b02131f358611bfedd9e99021d980a9548c479c7b3dca51f4e9fe88',
         $cascade_edits$[
 [
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546",
  "3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a"
 ],
 [
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90",
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638"
 ],
 [
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5",
  "d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58"
 ],
 [
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2",
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546','3c280c014bb8b55b14b834108ca4c2b76795e142c85c7633d594a751b959053a',
         $cascade_edits$[
 [
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90",
  "c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90','c0a35d01934c84d14dd46e3e9d861b25e2b72ba6c9579c0d0523ad6e448fa638',
         $cascade_edits$[
 [
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2",
  "2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd"
 ],
 [
  "788483722995c676937cf163669f25aaea2f3f8800577c7713da7b43a2cbf616",
  "59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b"
 ],
 [
  "0b45a430477de9be41f1d44a5392b37de62b7240d3f3e4de6b8969f2646da5c2",
  "a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905"
 ]
]$cascade_edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5','d391a861cd673c4f142430bc473f08213d038fc1c5109db49a36f34bbc73dc58',$edits$[
 [
  " ('access_labels_immutable_v1()','e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2',false,'v'),\n ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','a31691ae9d6b093191c08790d6361e58744f4bd7c52750c3350373514b2e1634',false,'v'),\n ('_authority_role_own_label_update_origin_v1(jsonb,jsonb,text,text)','271c95a36bd9ad75f48b2245beda5904ed54be9b9ec3020478836b67a30c7963',false,'v'),\n ('_authority_role_own_label_full_update_v1(jsonb,jsonb)','d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102',false,'v'),",
  " ('access_labels_immutable_v1()','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd',false,'v'),"
 ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()','e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2','2e56d53644063c497f877b72f72e8232311c93d68f9e86b8d6e30988f90427dd',$edits$[
 [
  " IF NEW.access_labels IS NOT DISTINCT FROM OLD.access_labels THEN RETURN NEW;END IF;\n IF TG_RELID='kaname.roles'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n  AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n  PERFORM kaname._authority_role_own_label_update_origin_v1(to_jsonb(OLD),to_jsonb(NEW)-'is_system',OLD.xmin::text,OLD.ctid::text);\n  RETURN NEW;\n END IF;",
  " IF NEW.access_labels IS NOT DISTINCT FROM OLD.access_labels THEN RETURN NEW;END IF;"
 ]
]$edits$::jsonb),
        ('authority_role_sequence_stamp_v3(jsonb)','788483722995c676937cf163669f25aaea2f3f8800577c7713da7b43a2cbf616','59e3f994e1253eb38256c201097cb2f71b213adaa2f9d7f4de98d786e2f89c2b',$edits$[
 [
  "  IF p_input->'create'='true' THEN\n   PERFORM kaname._authority_role_own_label_full_insert_v1(program,apply_budget);\n  ELSE\n   PERFORM kaname._authority_role_own_label_full_update_v1(program,apply_budget);\n  END IF;",
  "  PERFORM kaname._authority_role_own_label_full_insert_v1(program,apply_budget);"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','556df7fb5a0051830ec9bb04d1f4f43d72b654c0caeb0121a39c2126e25d9fe0','c02eea92d884eddefdcc36cb24e5d8ee75ab9593faa8860f1b83fe5d372b7221',$edits$[
 [
  "SET frozen=(s.frozen-ARRAY['own_label_insert','own_label_update'])||jsonb_build_object('mode','authorize')",
  "SET frozen=(s.frozen-'own_label_insert')||jsonb_build_object('mode','authorize')"
 ],
 [
  "    ELSIF previous=expected THEN\n        actual:=previous;\n    ELSE\n        UPDATE ONLY kaname.roles t SET name=r.name,description=r.description,rules=r.rules,permissions=r.permissions,\n          labels=r.labels,access_labels=r.access_labels,updated_at=r.updated_at",
  "    ELSE\n        UPDATE ONLY kaname.roles t SET name=r.name,description=r.description,rules=r.rules,permissions=r.permissions,labels=r.labels,updated_at=r.updated_at"
 ],
 [
  "'own_label_insert',CASE WHEN creation AND expected->'access_labels'<>'{}'::jsonb THEN expected-'is_system' END,\n      'own_label_update',own_update),",
  "'own_label_insert',CASE WHEN creation AND expected->'access_labels'<>'{}'::jsonb THEN expected-'is_system' END),"
 ],
 [
  "PERFORM kaname._authority_role_own_access_label_require_v1(sealed->'own_label_receipt',p_actor,previous,expected,p_at,\n            (apply_budget->>'rows')::integer,(apply_budget->>'reads')::integer);\n        IF NOT creation AND sealed#>'{own_label_retention,safe}' IS DISTINCT FROM 'true'::jsonb THEN\n            RAISE EXCEPTION 'role access label update requires materialized grant retention'\n              USING ERRCODE='42501',CONSTRAINT='role_own_access_label_retention';\n        END IF;\n        IF NOT creation AND previous->'access_labels' IS DISTINCT FROM expected->'access_labels' THEN\n            SELECT t.xmin::text,t.ctid::text INTO STRICT v_xmin,v_ctid FROM ONLY kaname.roles t\n              WHERE t.id=row_id AND to_jsonb(t)=previous;\n            own_update:=jsonb_build_object('old',previous,'new',expected-'is_system','xmin',v_xmin,'ctid',v_ctid);\n        END IF;",
  "PERFORM kaname._authority_role_own_access_label_require_v1(sealed->'own_label_receipt',p_actor,NULL,expected,p_at,\n            (apply_budget->>'rows')::integer,(apply_budget->>'reads')::integer);"
 ],
 [
  "    IF p_request#>'{role,access_labels}' IS NOT NULL THEN\n        previous:=nullif(decision#>'{row,old}','null'::jsonb);",
  "    IF creation AND expected->'access_labels'<>'{}'::jsonb THEN"
 ],
 [
  "    apply_budget jsonb:=p_request->'_apply_budget';\n    previous jsonb; own_update jsonb; v_xmin text; v_ctid text;",
  "    apply_budget jsonb:=p_request->'_apply_budget';"
 ]
]$edits$::jsonb),
        ('_authority_role_move_sequence_prepare_v1(jsonb,jsonb,jsonb,integer,integer)','0b45a430477de9be41f1d44a5392b37de62b7240d3f3e4de6b8969f2646da5c2','a4d238dc453c8691c8202b1cee98c4e4d69b93c9b930b1c62ba9065f96087905',$edits$[
 [
  "access_label_frozen:=access_label_frozen||jsonb_build_object('own_label_receipt',own_label_receipt,\n   'own_label_actor',own_label_actor,'own_label_retention',own_label_retention,\n   'own_label_rows',CASE WHEN NOT creation THEN jsonb_build_object('old',old_role,'new',new_role) END);",
  "access_label_frozen:=access_label_frozen||jsonb_build_object('own_label_receipt',own_label_receipt,'own_label_actor',own_label_actor);"
 ],
 [
  "  IF creation OR old_role->'name' IS DISTINCT FROM new_role->'name' THEN\n   BEGIN\n    LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;\n   EXCEPTION WHEN lock_not_available THEN\n    RAISE EXCEPTION 'protected role name reservation is busy' USING ERRCODE='40001';\n   END;\n  END IF;",
  "  -- The protected INSERT waits on the role ID and unique name before opening\n  -- the final clock. The row itself remains absent while Grant is decided.\n  BEGIN\n   LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;\n  EXCEPTION WHEN lock_not_available THEN\n   RAISE EXCEPTION 'protected Role.Create root is busy' USING ERRCODE='40001';\n  END;"
 ],
 [
  " OR (proposed ? 'access_labels' AND ((creation AND proposed->'access_labels'='{}'::jsonb)\n     OR kaname.access_labels_valid_v1(proposed->'access_labels') IS DISTINCT FROM true))\n OR (NOT creation AND ((mask ? 'access_labels') IS DISTINCT FROM (proposed ? 'access_labels')))",
  " OR (proposed ? 'access_labels' AND (NOT creation OR proposed->'access_labels'='{}'::jsonb\n     OR kaname.access_labels_valid_v1(proposed->'access_labels') IS DISTINCT FROM true))"
 ],
 [
  "own_label_receipt jsonb;own_label_retention jsonb;",
  "own_label_receipt jsonb;"
 ],
 [
  "  IF NOT creation THEN\n   own_label_retention:=kaname._authority_role_own_label_retention_hold_v1(old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+2+(own_label_retention->>'rows')::integer;\n   reads:=reads+2+(own_label_retention->>'reads')::integer;\n  END IF;\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(",
  "  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1("
 ],
 [
  " IF (creation AND new_role->'access_labels'<>'{}'::jsonb) OR (NOT creation AND mask ? 'access_labels') THEN",
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN"
 ],
 [
  "  IF mask ? 'access_labels' AND NOT promote AND old_role=new_role THEN\n   root_stamp:=(old_role->>'updated_at')::timestamptz;\n  ELSIF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;",
  "  IF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;"
 ],
 [
  "field_name NOT IN ('name','description','rules','permissions','labels','access_labels')",
  "field_name NOT IN ('name','description','rules','permissions','labels')"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer)','22503da77338aac7ec4c912416f31077407a5994547d13411272a5d538952759','654a918f01ceea4dd2068d9f40eade1d08035e12c91f0ca6d92e3d0cce64fa6d',$edits$[
 [
  "'own_label_receipt',own_label_receipt,'own_label_retention',own_label_retention",
  "'own_label_receipt',own_label_receipt"
 ],
 [
  "own_label_receipt jsonb; own_label_retention jsonb;",
  "own_label_receipt jsonb;"
 ],
 [
  "  IF NOT creation THEN\n   own_label_retention:=kaname._authority_role_own_label_retention_hold_v1(old_role,new_role,p_rows-scanned,p_reads-reads);\n   scanned:=scanned+2+(own_label_retention->>'rows')::integer;\n   reads:=reads+2+(own_label_retention->>'reads')::integer;\n  END IF;\n  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1(",
  "  BEGIN\n   own_label_receipt:=kaname._authority_role_own_access_label_hold_v1("
 ],
 [
  " IF (creation AND new_role->'access_labels'<>'{}'::jsonb) OR (NOT creation AND mask ? 'access_labels') THEN",
  " IF creation AND new_role->'access_labels'<>'{}'::jsonb THEN"
 ],
 [
  "  IF mask ? 'access_labels' AND NOT promote AND old_role=new_role THEN\n   root_stamp:=(old_role->>'updated_at')::timestamptz;\n  ELSIF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;",
  "  IF jsonb_array_length(mask)>0 THEN new_role:=new_role||jsonb_build_object('updated_at',root_stamp);END IF;"
 ],
 [
  "field_name NOT IN ('name','description','rules','permissions','labels','access_labels')",
  "field_name NOT IN ('name','description','rules','permissions','labels')"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)','f50577f0f351a25f3d536b985f4d70eadd77bdbdda293d8646f955e2a3127529','af3cecba304a88463750dfb137bf1fc47c22e2cee3a8f3c2ce73b33c144b3440',$edits$[
 [
  "need_reconcile:=creation OR fields ?| ARRAY['labels','access_labels'];",
  "need_reconcile:=creation OR fields ? 'labels';"
 ],
 [
  "ARRAY['name','description','rules','labels','access_labels']",
  "ARRAY['name','description','rules','labels']"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_row_image_v1(jsonb,jsonb,timestamptz)','9673ac087c1ce8f7edbf9f773d03c29283218e46329c83823b6ff5432aaf12aa','a26b59afef7d690bfcc0064cd4ba47f561cddb3e0b7398246fb13f28a293325a',$edits$[
 [
  "    IF mask ? 'access_labels' AND p_request->'rules'='false' AND result=p_old THEN RETURN p_old; END IF;\n    RETURN result||jsonb_build_object('updated_at'",
  "    RETURN result||jsonb_build_object('updated_at'"
 ],
 [
  "field NOT IN ('name','description','rules','permissions','labels','access_labels')",
  "field NOT IN ('name','description','rules','permissions','labels')"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_refs_v1(jsonb,jsonb)','6d6053bb6e412499e66b24d81a28aed65185cd2003f95c79ff611c181037d92b','985d092d29f53535fe3d9e2fb338f104373a93223de1c469a41e3c7599496592',$edits$[
 [
  "m.field#>>'{}' NOT IN ('name','description','rules','permissions','labels','access_labels')",
  "m.field#>>'{}' NOT IN ('name','description','rules','permissions','labels')"
 ],
 [
  "OR (r ? 'access_labels' AND (kaname.access_labels_valid_v1(r->'access_labels') IS DISTINCT FROM true\n          OR (p_request->'create'='true'::jsonb AND r->'access_labels'='{}'::jsonb)))\n      OR (p_request->'create'='false'::jsonb AND\n          ((p_request->'mask' ? 'access_labels') IS DISTINCT FROM (r ? 'access_labels')))",
  "OR (r ? 'access_labels' AND (p_request->'create' IS DISTINCT FROM 'true'::jsonb\n          OR kaname.access_labels_valid_v1(r->'access_labels') IS DISTINCT FROM true\n          OR r->'access_labels'='{}'::jsonb))"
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

DROP FUNCTION kaname._authority_role_own_label_full_update_v1(jsonb,jsonb);
DROP FUNCTION kaname._authority_role_own_label_update_origin_v1(jsonb,jsonb,text,text);
DROP FUNCTION kaname._authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer);
