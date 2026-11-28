-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Keep direct Role grants across an access label change when their held
-- authored and projected predicates do not lose an already matching source.

-- +goose Up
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
        ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','a31691ae9d6b093191c08790d6361e58744f4bd7c52750c3350373514b2e1634','93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002',jsonb_build_array(
jsonb_build_array($previous$    used_reads integer:=8;
$previous$,$changed$    used_reads integer:=8;
    row_count integer;
    member_ids text[];
    ledger_facts jsonb;
    valid_members boolean;
    valid_ledger boolean;
    valid_facts boolean;
    holder_id text;
    holder_role text;
    holder_rules jsonb;
    predicate jsonb;
$changed$),
jsonb_build_array($previous$    RETURN jsonb_build_object('safe',supported,'rows',used_rows,'reads',used_reads);
$previous$,$changed$    IF supported OR p_old->'labels' IS DISTINCT FROM p_new->'labels'
       OR p_old->'rules' IS DISTINCT FROM p_new->'rules' THEN
        RETURN jsonb_build_object('safe',supported,'rows',used_rows,'reads',used_reads);
    END IF;

    -- A role with unchanged ordinary labels and rules can carry standing
    -- grants whose protected predicates still match. Keep only the case with
    -- complete direct-member provenance and no descendant or pending scope.
    IF used_rows+3>p_rows OR used_reads+3>p_reads THEN
        RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role' AND root_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact WHERE object_type='iam_role' AND object_id=sid) THEN
        RETURN jsonb_build_object('safe',false,'rows',used_rows+3,'reads',used_reads+3);
    END IF;
    used_rows:=used_rows+3;
    used_reads:=used_reads+3;
    IF used_rows+4>p_rows OR used_reads+6>p_reads THEN
        RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
    END IF;
    LOCK TABLE ONLY kaname.access_bindings,ONLY kaname.roles,ONLY kaname.role_rule_selectors IN SHARE MODE NOWAIT;
    used_rows:=used_rows+1;
    used_reads:=used_reads+1;

    SELECT count(*)::integer,coalesce(array_agg(m.binding_id),ARRAY[]::text[]),
        coalesce(bool_and(m.active_holder),true) INTO row_count,member_ids,valid_members
      FROM (SELECT m.binding_id,(m.role_id=b.role_id AND m.verification_status='ACTIVE') IS TRUE AS active_holder
        FROM ONLY kaname.access_binding_target_members m LEFT JOIN ONLY kaname.access_bindings b ON b.id=m.binding_id
        WHERE m.object_type='iam.role' AND m.object_id=sid LIMIT p_rows-used_rows+1) m;
    used_rows:=used_rows+row_count;
    used_reads:=used_reads+2;
    IF used_rows>=p_rows THEN RAISE EXCEPTION 'role access label member budget exhausted' USING ERRCODE='54000'; END IF;
    IF NOT valid_members THEN RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads); END IF;

    SELECT count(*)::integer,
        coalesce(jsonb_object_agg(jsonb_build_array(l.relation,CASE WHEN l.fga_user='user:*'
          THEN 'system_class:authenticated' ELSE l.fga_user END)::text,true),'{}'),
        coalesce(bool_and(l.source='member' AND l.member_object_type='iam.role' AND l.member_object_id=sid
          AND l.object='iam_role:'||sid AND l.binding_id=ANY(member_ids)),true)
    INTO row_count,ledger_facts,valid_ledger FROM (
        SELECT binding_id,relation,fga_user,object,source,member_object_type,member_object_id
          FROM ONLY kaname.access_binding_emitted_tuples WHERE member_object_type='iam.role' AND member_object_id=sid
        UNION ALL
        SELECT binding_id,relation,fga_user,object,source,member_object_type,member_object_id
          FROM ONLY kaname.access_binding_emitted_tuples WHERE object='iam_role:'||sid
            AND (member_object_type,member_object_id) IS DISTINCT FROM ('iam.role',sid)
        LIMIT p_rows-used_rows+1
    ) l;
    used_rows:=used_rows+row_count;
    used_reads:=used_reads+2;
    IF used_rows>=p_rows THEN RAISE EXCEPTION 'role access label ledger budget exhausted' USING ERRCODE='54000'; END IF;
    IF NOT valid_ledger THEN RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads); END IF;

    SELECT count(*)::integer,coalesce(bool_and(f.condition_name='' AND
        ledger_facts ? jsonb_build_array(f.relation,f.subject)::text),true) INTO row_count,valid_facts
      FROM (SELECT relation,subject,condition_name FROM ONLY kaname.relation_fact
        WHERE object_type='iam_role' AND object_id=sid
         AND (relation,subject) IS DISTINCT FROM ('account','account:'||(p_old->>'account_id'))
        LIMIT p_rows-used_rows+1) f;
    used_rows:=used_rows+row_count;
    used_reads:=used_reads+1;
    IF used_rows>p_rows THEN RAISE EXCEPTION 'role access label fact budget exhausted' USING ERRCODE='54000'; END IF;
    IF NOT valid_facts THEN RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads); END IF;

    -- Confirm both the authored and projected protected predicates of every
    -- physical holder. Looking at both covers projections awaiting repair.
    -- Holder eligibility must remain open at the final clock.
    FOR holder_id IN SELECT DISTINCT value FROM unnest(member_ids) ids(value) LOOP
        IF used_rows+3>p_rows OR used_reads+4>p_reads THEN
            RAISE EXCEPTION 'role access label holder budget exhausted' USING ERRCODE='54000';
        END IF;
        SELECT r.id,r.rules INTO holder_role,holder_rules FROM ONLY kaname.access_bindings b
          JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
          WHERE b.id=holder_id AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.expires_at IS NULL;
        used_rows:=used_rows+2;
        used_reads:=used_reads+2;
        IF NOT FOUND OR kaname.access_label_rules_valid_v1(holder_rules) IS DISTINCT FROM true THEN
            RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads);
        END IF;
        FOR predicate IN
            SELECT node->'match_access_labels' FROM jsonb_array_elements(holder_rules) authored(rule)
              CROSS JOIN LATERAL jsonb_array_elements(jsonb_build_array(rule)||coalesce(rule->'children','[]'::jsonb)) children(node)
            UNION ALL
            SELECT s.match_access_labels FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=holder_role AND s.arm='access_labels'
            UNION ALL
            SELECT s.container_match_access_labels FROM ONLY kaname.role_rule_selectors s
              WHERE s.role_id=holder_role AND s.container_arm='access_labels'
            LIMIT p_rows-used_rows+1
        LOOP
            used_rows:=used_rows+1;
            IF used_rows>p_rows THEN RAISE EXCEPTION 'role access label predicate budget exhausted' USING ERRCODE='54000'; END IF;
            IF predicate IS NOT NULL AND (p_old->'access_labels') @> predicate AND NOT ((p_new->'access_labels') @> predicate) THEN
                RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads+2);
            END IF;
        END LOOP;
        used_reads:=used_reads+2;
    END LOOP;
    RETURN jsonb_build_object('safe',true,'rows',used_rows,'reads',used_reads);
$changed$)
)),
        ('authority_access_label_storage_valid_v1()','739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd','48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b',$edits$[
 [
  "a31691ae9d6b093191c08790d6361e58744f4bd7c52750c3350373514b2e1634",
  "93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','d2fc73dab44368e9bdad0f60767ff47ddefcda8699395b2a0b44054edf5b6f00','87a4a3cfc0e8808974f01c188b0de99fcb9fcb53f46c7336f55bee0f73e0595e',$edits$[
 [
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd",
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db','e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d',$edits$[
 [
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd",
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b"
 ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','64ae34499663c5bed99534d8e7c837c428057c65d5fd970238639fe33b1c85b0','e1f668547c9de9bb392bdaeb5118d4df8ce0120064b68605c479b21ca3fb199c',$edits$[
 [
  "cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db",
  "e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d"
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
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e1f668547c9de9bb392bdaeb5118d4df8ce0120064b68605c479b21ca3fb199c','64ae34499663c5bed99534d8e7c837c428057c65d5fd970238639fe33b1c85b0',$edits$[
 [
  "e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d",
  "cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d','cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db',$edits$[
 [
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b",
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','87a4a3cfc0e8808974f01c188b0de99fcb9fcb53f46c7336f55bee0f73e0595e','d2fc73dab44368e9bdad0f60767ff47ddefcda8699395b2a0b44054edf5b6f00',$edits$[
 [
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b",
  "739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b','739b43651166bb179e5114b74fe458a50fd20f6d014b360eb86deb6fa38082cd',$edits$[
 [
  "93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002",
  "a31691ae9d6b093191c08790d6361e58744f4bd7c52750c3350373514b2e1634"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002','a31691ae9d6b093191c08790d6361e58744f4bd7c52750c3350373514b2e1634',jsonb_build_array(
jsonb_build_array($previous$    IF supported OR p_old->'labels' IS DISTINCT FROM p_new->'labels'
       OR p_old->'rules' IS DISTINCT FROM p_new->'rules' THEN
        RETURN jsonb_build_object('safe',supported,'rows',used_rows,'reads',used_reads);
    END IF;

    -- A role with unchanged ordinary labels and rules can carry standing
    -- grants whose protected predicates still match. Keep only the case with
    -- complete direct-member provenance and no descendant or pending scope.
    IF used_rows+3>p_rows OR used_reads+3>p_reads THEN
        RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role' AND root_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact WHERE object_type='iam_role' AND object_id=sid) THEN
        RETURN jsonb_build_object('safe',false,'rows',used_rows+3,'reads',used_reads+3);
    END IF;
    used_rows:=used_rows+3;
    used_reads:=used_reads+3;
    IF used_rows+4>p_rows OR used_reads+6>p_reads THEN
        RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
    END IF;
    LOCK TABLE ONLY kaname.access_bindings,ONLY kaname.roles,ONLY kaname.role_rule_selectors IN SHARE MODE NOWAIT;
    used_rows:=used_rows+1;
    used_reads:=used_reads+1;

    SELECT count(*)::integer,coalesce(array_agg(m.binding_id),ARRAY[]::text[]),
        coalesce(bool_and(m.active_holder),true) INTO row_count,member_ids,valid_members
      FROM (SELECT m.binding_id,(m.role_id=b.role_id AND m.verification_status='ACTIVE') IS TRUE AS active_holder
        FROM ONLY kaname.access_binding_target_members m LEFT JOIN ONLY kaname.access_bindings b ON b.id=m.binding_id
        WHERE m.object_type='iam.role' AND m.object_id=sid LIMIT p_rows-used_rows+1) m;
    used_rows:=used_rows+row_count;
    used_reads:=used_reads+2;
    IF used_rows>=p_rows THEN RAISE EXCEPTION 'role access label member budget exhausted' USING ERRCODE='54000'; END IF;
    IF NOT valid_members THEN RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads); END IF;

    SELECT count(*)::integer,
        coalesce(jsonb_object_agg(jsonb_build_array(l.relation,CASE WHEN l.fga_user='user:*'
          THEN 'system_class:authenticated' ELSE l.fga_user END)::text,true),'{}'),
        coalesce(bool_and(l.source='member' AND l.member_object_type='iam.role' AND l.member_object_id=sid
          AND l.object='iam_role:'||sid AND l.binding_id=ANY(member_ids)),true)
    INTO row_count,ledger_facts,valid_ledger FROM (
        SELECT binding_id,relation,fga_user,object,source,member_object_type,member_object_id
          FROM ONLY kaname.access_binding_emitted_tuples WHERE member_object_type='iam.role' AND member_object_id=sid
        UNION ALL
        SELECT binding_id,relation,fga_user,object,source,member_object_type,member_object_id
          FROM ONLY kaname.access_binding_emitted_tuples WHERE object='iam_role:'||sid
            AND (member_object_type,member_object_id) IS DISTINCT FROM ('iam.role',sid)
        LIMIT p_rows-used_rows+1
    ) l;
    used_rows:=used_rows+row_count;
    used_reads:=used_reads+2;
    IF used_rows>=p_rows THEN RAISE EXCEPTION 'role access label ledger budget exhausted' USING ERRCODE='54000'; END IF;
    IF NOT valid_ledger THEN RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads); END IF;

    SELECT count(*)::integer,coalesce(bool_and(f.condition_name='' AND
        ledger_facts ? jsonb_build_array(f.relation,f.subject)::text),true) INTO row_count,valid_facts
      FROM (SELECT relation,subject,condition_name FROM ONLY kaname.relation_fact
        WHERE object_type='iam_role' AND object_id=sid
         AND (relation,subject) IS DISTINCT FROM ('account','account:'||(p_old->>'account_id'))
        LIMIT p_rows-used_rows+1) f;
    used_rows:=used_rows+row_count;
    used_reads:=used_reads+1;
    IF used_rows>p_rows THEN RAISE EXCEPTION 'role access label fact budget exhausted' USING ERRCODE='54000'; END IF;
    IF NOT valid_facts THEN RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads); END IF;

    -- Confirm both the authored and projected protected predicates of every
    -- physical holder. Looking at both covers projections awaiting repair.
    -- Holder eligibility must remain open at the final clock.
    FOR holder_id IN SELECT DISTINCT value FROM unnest(member_ids) ids(value) LOOP
        IF used_rows+3>p_rows OR used_reads+4>p_reads THEN
            RAISE EXCEPTION 'role access label holder budget exhausted' USING ERRCODE='54000';
        END IF;
        SELECT r.id,r.rules INTO holder_role,holder_rules FROM ONLY kaname.access_bindings b
          JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
          WHERE b.id=holder_id AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.expires_at IS NULL;
        used_rows:=used_rows+2;
        used_reads:=used_reads+2;
        IF NOT FOUND OR kaname.access_label_rules_valid_v1(holder_rules) IS DISTINCT FROM true THEN
            RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads);
        END IF;
        FOR predicate IN
            SELECT node->'match_access_labels' FROM jsonb_array_elements(holder_rules) authored(rule)
              CROSS JOIN LATERAL jsonb_array_elements(jsonb_build_array(rule)||coalesce(rule->'children','[]'::jsonb)) children(node)
            UNION ALL
            SELECT s.match_access_labels FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=holder_role AND s.arm='access_labels'
            UNION ALL
            SELECT s.container_match_access_labels FROM ONLY kaname.role_rule_selectors s
              WHERE s.role_id=holder_role AND s.container_arm='access_labels'
            LIMIT p_rows-used_rows+1
        LOOP
            used_rows:=used_rows+1;
            IF used_rows>p_rows THEN RAISE EXCEPTION 'role access label predicate budget exhausted' USING ERRCODE='54000'; END IF;
            IF predicate IS NOT NULL AND (p_old->'access_labels') @> predicate AND NOT ((p_new->'access_labels') @> predicate) THEN
                RETURN jsonb_build_object('safe',false,'rows',used_rows,'reads',used_reads+2);
            END IF;
        END LOOP;
        used_reads:=used_reads+2;
    END LOOP;
    RETURN jsonb_build_object('safe',true,'rows',used_rows,'reads',used_reads);
$previous$,$changed$    RETURN jsonb_build_object('safe',supported,'rows',used_rows,'reads',used_reads);
$changed$),
jsonb_build_array($previous$    used_reads integer:=8;
    row_count integer;
    member_ids text[];
    ledger_facts jsonb;
    valid_members boolean;
    valid_ledger boolean;
    valid_facts boolean;
    holder_id text;
    holder_role text;
    holder_rules jsonb;
    predicate jsonb;
$previous$,$changed$    used_reads integer:=8;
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
