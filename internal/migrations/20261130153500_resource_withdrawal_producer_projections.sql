-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- #1043: read only the ordinal header or the current statement operations for resource withdrawal.
-- Repin storage validators in dependency order and restore them in reverse order.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text;
        marker text; needle text; original_acl aclitem[]; installed_body text; installed_acl aclitem[];
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource withdrawal projection predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1,'_authority_resource_manifest_projection_v1(text,integer)',
         'ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b',
         '5e7bf631ad10e4c9879863c20ff62c9bdc856a295416ab5e7f1beb84daf0058f',jsonb_build_array(
            jsonb_build_array($before$NOT IN ('full','selector_statement','selector_write','required')$before$,$after$NOT IN ('full','selector_statement','selector_write','required','ordinal')$after$),
            jsonb_build_array($before$        CASE WHEN scope.mode='full' THEN to_jsonb(m) END AS full_header,
        CASE WHEN scope.mode<>'full' THEN m.writes END AS projected_writes,$before$,$after$        CASE WHEN scope.mode='full' THEN to_jsonb(m) END AS full_header,
        CASE WHEN scope.mode='ordinal' THEN jsonb_build_object(
          'state',m.state,'intent',jsonb_build_object('Action',m.intent->'Action'),
          'object_command',m.object_command,'registration_program_claimed',m.registration_program_claimed,
          -- Keep the immutable program array for the Gen1 preceding-role check.
          'registration_program',jsonb_set_lax('{}'::jsonb,'{commands}',m.registration_program->'commands',true,'return_target'),
          'registration_step_obligations',m.registration_step_obligations,
          'consumed_subject_change_ids',m.consumed_subject_change_ids,
          'consumed_registration_bindings',m.consumed_registration_bindings,
          'consumed_reconcile_ids',m.consumed_reconcile_ids,
          'consumed_required_writes',m.consumed_required_writes,
          'consumed_audit_ids',m.consumed_audit_ids,
          'consumed_object_folds',m.consumed_object_folds) END AS ordinal_header,
        CASE WHEN scope.mode IN ('selector_statement','selector_write','required') THEN m.writes END AS projected_writes,$after$),
            jsonb_build_array($before$  SELECT CASE WHEN p_mode<>'full' AND m.state='body'
               AND m.intent->'Action'='2'::jsonb AND NOT (m.intent ? 'kind') THEN p_mode
              ELSE 'full' END AS mode$before$,$after$  SELECT CASE WHEN p_mode<>'full' AND m.state='body' AND NOT (m.intent ? 'kind')
               AND CASE WHEN p_mode IN ('ordinal','selector_statement') THEN
                    m.intent->>'Action'='2' AND m.intent->'Action' IN ('2'::jsonb,'"2"'::jsonb)
                   ELSE m.intent->'Action'='2'::jsonb END THEN p_mode
              ELSE 'full' END AS mode$after$),
            jsonb_build_array($before$  header:=frame.full_header;
  RETURN;
 END IF;
 writes_type:=jsonb_typeof(frame.projected_writes);$before$,$after$  header:=frame.full_header;
  RETURN;
 ELSIF selected_mode='ordinal' THEN
  header:=frame.ordinal_header;
  RETURN;
 END IF;
 writes_type:=jsonb_typeof(frame.projected_writes);$after$),
            jsonb_build_array($before$statement_operations:=frame.program->'commands'->(frame.command-1)->'operations'->'role_rule_selectors';$before$,$after$statement_operations:=frame.program->'commands'->(frame.command-1)->'operations';$after$))),
        (2,'authority_resource_registration_step_v2(integer)',
         '601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19',
         'd5e9691816f7950b24226bd6bbd55218d1114f20578226196ade57c760f4d8ce',jsonb_build_array(
            jsonb_build_array($before$manifest:=kaname._authority_resource_manifest_v2();$before$,$after$SELECT p.header INTO STRICT manifest FROM kaname._authority_resource_manifest_projection_v1('ordinal',NULL) p;$after$))),
        (3,'authority_protocol_statement_guard()',
         '0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159',
         '1d9268019040c219beed3b917b68952044da1cd5979a9f97aa546cf621f3b3db',jsonb_build_array(
            jsonb_build_array($before$TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')$before$,$after$TG_TABLE_SCHEMA='kaname' AND TG_OP IN ('INSERT','UPDATE','DELETE')$after$),
            jsonb_build_array($before$coalesce(resource_projection.statement_operations,'[]'::jsonb) ? TG_OP$before$,$after$coalesce(resource_projection.statement_operations->TG_TABLE_NAME,'[]'::jsonb) ? TG_OP$after$))),
        (4,'_authority_crud_storage_v3()',
         '03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d',
         '42f26d3d9df3b7302b2147939a0ef40ee3ef326ace06e934ffb4619c4937342b',jsonb_build_array(
            jsonb_build_array($before$ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b$before$,$after$5e7bf631ad10e4c9879863c20ff62c9bdc856a295416ab5e7f1beb84daf0058f$after$),
            jsonb_build_array($before$601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19$before$,$after$d5e9691816f7950b24226bd6bbd55218d1114f20578226196ade57c760f4d8ce$after$),
            jsonb_build_array($before$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$before$,$after$1d9268019040c219beed3b917b68952044da1cd5979a9f97aa546cf621f3b3db$after$))),
        (5,'_authority_full_contract_storage_v3()',
         '57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657',
         'f03d69f2c870ed0e807df24f77368d2831e5bfee9a0a42ae4e95987333b4065f',jsonb_build_array(
            jsonb_build_array($before$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$before$,$after$1d9268019040c219beed3b917b68952044da1cd5979a9f97aa546cf621f3b3db$after$),
            jsonb_build_array($before$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$before$,$after$42f26d3d9df3b7302b2147939a0ef40ee3ef326ace06e934ffb4619c4937342b$after$))),
        (6,'authority_metadata_service_account_access_label_ready_v1()',
         '61b007adf9a49ea7cdc816103c576b76fc76a8c3cc29bba4f4e333c8c2d1b1ba',
         'cab5aef9035c5b8ec690bfc9b0abcdd79c10327752ee98d1ad6c2081a9ef4640',jsonb_build_array(
            jsonb_build_array($before$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$before$,$after$42f26d3d9df3b7302b2147939a0ef40ee3ef326ace06e934ffb4619c4937342b$after$),
            jsonb_build_array($before$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$before$,$after$f03d69f2c870ed0e807df24f77368d2831e5bfee9a0a42ae4e95987333b4065f$after$))),
        (7,'_authority_metadata_user_exports_v1(oid,boolean)',
         'ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613',
         'ea5a18f947784966562218f70bab5d7c6d7855798d0919f1a7611518f793daa1',jsonb_build_array(
            jsonb_build_array($before$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$before$,$after$f03d69f2c870ed0e807df24f77368d2831e5bfee9a0a42ae4e95987333b4065f$after$))),
        (8,'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'c0b01765d0ff76e8a699f30e7917cd985d8e1abc419fddc772d41d9970b6e086',
         'e472068e32af198c1137b5cc57018890985c750a6b26ed91a5a5b3feff098efe',jsonb_build_array(
            jsonb_build_array($before$ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613$before$,$after$ea5a18f947784966562218f70bab5d7c6d7855798d0919f1a7611518f793daa1$after$)))
    ) AS edits(position,signature,prior,installed,body_edits) ORDER BY position LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid),p.proacl INTO STRICT original,definition,original_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'resource withdrawal projection predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'resource withdrawal projection edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource withdrawal projection intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        SELECT p.prosrc,p.proacl INTO STRICT installed_body,installed_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF installed_body IS DISTINCT FROM body OR installed_acl IS DISTINCT FROM original_acl THEN
            RAISE EXCEPTION 'resource withdrawal projection installed function differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource withdrawal projection installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text;
        marker text; needle text; original_acl aclitem[]; installed_body text; installed_acl aclitem[];
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource withdrawal projection predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1,'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'e472068e32af198c1137b5cc57018890985c750a6b26ed91a5a5b3feff098efe',
         'c0b01765d0ff76e8a699f30e7917cd985d8e1abc419fddc772d41d9970b6e086',jsonb_build_array(
            jsonb_build_array($before$ea5a18f947784966562218f70bab5d7c6d7855798d0919f1a7611518f793daa1$before$,$after$ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613$after$))),
        (2,'_authority_metadata_user_exports_v1(oid,boolean)',
         'ea5a18f947784966562218f70bab5d7c6d7855798d0919f1a7611518f793daa1',
         'ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613',jsonb_build_array(
            jsonb_build_array($before$f03d69f2c870ed0e807df24f77368d2831e5bfee9a0a42ae4e95987333b4065f$before$,$after$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$after$))),
        (3,'authority_metadata_service_account_access_label_ready_v1()',
         'cab5aef9035c5b8ec690bfc9b0abcdd79c10327752ee98d1ad6c2081a9ef4640',
         '61b007adf9a49ea7cdc816103c576b76fc76a8c3cc29bba4f4e333c8c2d1b1ba',jsonb_build_array(
            jsonb_build_array($before$f03d69f2c870ed0e807df24f77368d2831e5bfee9a0a42ae4e95987333b4065f$before$,$after$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$after$),
            jsonb_build_array($before$42f26d3d9df3b7302b2147939a0ef40ee3ef326ace06e934ffb4619c4937342b$before$,$after$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$after$))),
        (4,'_authority_full_contract_storage_v3()',
         'f03d69f2c870ed0e807df24f77368d2831e5bfee9a0a42ae4e95987333b4065f',
         '57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657',jsonb_build_array(
            jsonb_build_array($before$42f26d3d9df3b7302b2147939a0ef40ee3ef326ace06e934ffb4619c4937342b$before$,$after$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$after$),
            jsonb_build_array($before$1d9268019040c219beed3b917b68952044da1cd5979a9f97aa546cf621f3b3db$before$,$after$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$after$))),
        (5,'_authority_crud_storage_v3()',
         '42f26d3d9df3b7302b2147939a0ef40ee3ef326ace06e934ffb4619c4937342b',
         '03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d',jsonb_build_array(
            jsonb_build_array($before$1d9268019040c219beed3b917b68952044da1cd5979a9f97aa546cf621f3b3db$before$,$after$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$after$),
            jsonb_build_array($before$d5e9691816f7950b24226bd6bbd55218d1114f20578226196ade57c760f4d8ce$before$,$after$601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19$after$),
            jsonb_build_array($before$5e7bf631ad10e4c9879863c20ff62c9bdc856a295416ab5e7f1beb84daf0058f$before$,$after$ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b$after$))),
        (6,'authority_protocol_statement_guard()',
         '1d9268019040c219beed3b917b68952044da1cd5979a9f97aa546cf621f3b3db',
         '0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159',jsonb_build_array(
            jsonb_build_array($before$coalesce(resource_projection.statement_operations->TG_TABLE_NAME,'[]'::jsonb) ? TG_OP$before$,$after$coalesce(resource_projection.statement_operations,'[]'::jsonb) ? TG_OP$after$),
            jsonb_build_array($before$TG_TABLE_SCHEMA='kaname' AND TG_OP IN ('INSERT','UPDATE','DELETE')$before$,$after$TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')$after$))),
        (7,'authority_resource_registration_step_v2(integer)',
         'd5e9691816f7950b24226bd6bbd55218d1114f20578226196ade57c760f4d8ce',
         '601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19',jsonb_build_array(
            jsonb_build_array($before$SELECT p.header INTO STRICT manifest FROM kaname._authority_resource_manifest_projection_v1('ordinal',NULL) p;$before$,$after$manifest:=kaname._authority_resource_manifest_v2();$after$))),
        (8,'_authority_resource_manifest_projection_v1(text,integer)',
         '5e7bf631ad10e4c9879863c20ff62c9bdc856a295416ab5e7f1beb84daf0058f',
         'ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b',jsonb_build_array(
            jsonb_build_array($before$statement_operations:=frame.program->'commands'->(frame.command-1)->'operations';$before$,$after$statement_operations:=frame.program->'commands'->(frame.command-1)->'operations'->'role_rule_selectors';$after$),
            jsonb_build_array($before$  header:=frame.full_header;
  RETURN;
 ELSIF selected_mode='ordinal' THEN
  header:=frame.ordinal_header;
  RETURN;
 END IF;
 writes_type:=jsonb_typeof(frame.projected_writes);$before$,$after$  header:=frame.full_header;
  RETURN;
 END IF;
 writes_type:=jsonb_typeof(frame.projected_writes);$after$),
            jsonb_build_array($before$  SELECT CASE WHEN p_mode<>'full' AND m.state='body' AND NOT (m.intent ? 'kind')
               AND CASE WHEN p_mode IN ('ordinal','selector_statement') THEN
                    m.intent->>'Action'='2' AND m.intent->'Action' IN ('2'::jsonb,'"2"'::jsonb)
                   ELSE m.intent->'Action'='2'::jsonb END THEN p_mode
              ELSE 'full' END AS mode$before$,$after$  SELECT CASE WHEN p_mode<>'full' AND m.state='body'
               AND m.intent->'Action'='2'::jsonb AND NOT (m.intent ? 'kind') THEN p_mode
              ELSE 'full' END AS mode$after$),
            jsonb_build_array($before$        CASE WHEN scope.mode='full' THEN to_jsonb(m) END AS full_header,
        CASE WHEN scope.mode='ordinal' THEN jsonb_build_object(
          'state',m.state,'intent',jsonb_build_object('Action',m.intent->'Action'),
          'object_command',m.object_command,'registration_program_claimed',m.registration_program_claimed,
          -- Keep the immutable program array for the Gen1 preceding-role check.
          'registration_program',jsonb_set_lax('{}'::jsonb,'{commands}',m.registration_program->'commands',true,'return_target'),
          'registration_step_obligations',m.registration_step_obligations,
          'consumed_subject_change_ids',m.consumed_subject_change_ids,
          'consumed_registration_bindings',m.consumed_registration_bindings,
          'consumed_reconcile_ids',m.consumed_reconcile_ids,
          'consumed_required_writes',m.consumed_required_writes,
          'consumed_audit_ids',m.consumed_audit_ids,
          'consumed_object_folds',m.consumed_object_folds) END AS ordinal_header,
        CASE WHEN scope.mode IN ('selector_statement','selector_write','required') THEN m.writes END AS projected_writes,$before$,$after$        CASE WHEN scope.mode='full' THEN to_jsonb(m) END AS full_header,
        CASE WHEN scope.mode<>'full' THEN m.writes END AS projected_writes,$after$),
            jsonb_build_array($before$NOT IN ('full','selector_statement','selector_write','required','ordinal')$before$,$after$NOT IN ('full','selector_statement','selector_write','required')$after$)))
    ) AS edits(position,signature,prior,installed,body_edits) ORDER BY position LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid),p.proacl INTO STRICT original,definition,original_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'resource withdrawal projection predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'resource withdrawal projection edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource withdrawal projection intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        SELECT p.prosrc,p.proacl INTO STRICT installed_body,installed_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF installed_body IS DISTINCT FROM body OR installed_acl IS DISTINCT FROM original_acl THEN
            RAISE EXCEPTION 'resource withdrawal projection installed function differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource withdrawal projection installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd
