-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- #1043: compare resource lock witnesses in sets against one fresh lock snapshot per call.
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
        RAISE EXCEPTION 'resource manifest lock witness predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_manifest_projection_v1(text,integer)',
         '43e4a6e24a8466fa3e120b316a0d2c37fe49b2eb966859cfca6b7e9a1abcf750',
         'ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b',jsonb_build_array(
            jsonb_build_array($before$ ), relation_check AS MATERIALIZED (
  SELECT EXISTS(SELECT FROM jsonb_array_elements(frame.held_relations) AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='relation'
    AND h.relation=(w.item->>'oid')::oid AND h.mode=w.item->>'mode'
    OFFSET 0)) AS missing
 )
 -- Сначала проверяем relation. OFFSET 0 сохраняет проверку каждого
 -- свидетеля до перехода к следующему по уже материализованному набору.
 SELECT r.missing,CASE WHEN r.missing THEN false ELSE
  EXISTS(SELECT FROM jsonb_array_elements(frame.held_advisory) AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='advisory'
    AND h.classid=(w.item->>'classid')::oid AND h.objid=(w.item->>'objid')::oid
    AND h.objsubid=(w.item->>'objsubid')::smallint AND h.mode=w.item->>'mode'
    OFFSET 0))
  END INTO relation_missing,advisory_missing FROM relation_check r;$before$,$after$ ), relation_check AS MATERIALIZED (
  SELECT EXISTS(
   SELECT (w.item->>'oid')::oid,w.item->>'mode'
   FROM jsonb_array_elements(frame.held_relations) AS w(item)
   EXCEPT
   SELECT h.relation,h.mode FROM held h
   WHERE h.locktype='relation' AND h.relation IS NOT NULL AND h.mode IS NOT NULL
  ) AS missing
 )
 -- EXCEPT treats NULLs as equal. The held side requires complete lock keys.
 -- Check relation first and only read advisory witnesses if every relation matches.
 SELECT r.missing,CASE WHEN r.missing THEN false ELSE EXISTS(
  SELECT (w.item->>'classid')::oid,(w.item->>'objid')::oid,(w.item->>'objsubid')::smallint,w.item->>'mode'
  FROM jsonb_array_elements(frame.held_advisory) AS w(item)
  EXCEPT
  SELECT h.classid,h.objid,h.objsubid,h.mode FROM held h
  WHERE h.locktype='advisory' AND h.classid IS NOT NULL AND h.objid IS NOT NULL
   AND h.objsubid IS NOT NULL AND h.mode IS NOT NULL
 ) END INTO relation_missing,advisory_missing FROM relation_check r;$after$))),
        ('_authority_crud_storage_v3()',
         '612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8',
         '03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d',jsonb_build_array(
            jsonb_build_array($before$43e4a6e24a8466fa3e120b316a0d2c37fe49b2eb966859cfca6b7e9a1abcf750$before$,$after$ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b$after$))),
        ('_authority_full_contract_storage_v3()',
         '20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183',
         '57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657',jsonb_build_array(
            jsonb_build_array($before$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$before$,$after$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$after$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '83648efa4e777dc098e782a80b8fe38ddd57bcf72406a6229ca3547995679fba',
         '61b007adf9a49ea7cdc816103c576b76fc76a8c3cc29bba4f4e333c8c2d1b1ba',jsonb_build_array(
            jsonb_build_array($before$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$before$,$after$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$after$),
            jsonb_build_array($before$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$before$,$after$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$after$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460',
         'ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613',jsonb_build_array(
            jsonb_build_array($before$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$before$,$after$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$after$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'f4658f07b4971c2b837246a4b247eaf734efb6f517940c0e834dde814b8b70df',
         'c0b01765d0ff76e8a699f30e7917cd985d8e1abc419fddc772d41d9970b6e086',jsonb_build_array(
            jsonb_build_array($before$ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460$before$,$after$ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613$after$)))
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid),p.proacl INTO STRICT original,definition,original_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'resource manifest lock witness predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'resource manifest lock witness edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource manifest lock witness intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        SELECT p.prosrc,p.proacl INTO STRICT installed_body,installed_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF installed_body IS DISTINCT FROM body OR installed_acl IS DISTINCT FROM original_acl THEN
            RAISE EXCEPTION 'resource manifest lock witness installed function differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource manifest lock witness installed storage differs' USING ERRCODE='55000';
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
        RAISE EXCEPTION 'resource manifest lock witness predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'c0b01765d0ff76e8a699f30e7917cd985d8e1abc419fddc772d41d9970b6e086',
         'f4658f07b4971c2b837246a4b247eaf734efb6f517940c0e834dde814b8b70df',jsonb_build_array(
            jsonb_build_array($before$ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613$before$,$after$ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460$after$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ac61bd3a8708f915592a9ef7db607ece1fcbd933728b782cba5875eed44df613',
         'ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460',jsonb_build_array(
            jsonb_build_array($before$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$before$,$after$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$after$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '61b007adf9a49ea7cdc816103c576b76fc76a8c3cc29bba4f4e333c8c2d1b1ba',
         '83648efa4e777dc098e782a80b8fe38ddd57bcf72406a6229ca3547995679fba',jsonb_build_array(
            jsonb_build_array($before$57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657$before$,$after$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$after$),
            jsonb_build_array($before$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$before$,$after$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$after$))),
        ('_authority_full_contract_storage_v3()',
         '57b47868c94ccfbf6c8d017bf5826119263a8b8fb3724a1aa5d9d6d9da210657',
         '20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183',jsonb_build_array(
            jsonb_build_array($before$03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d$before$,$after$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$after$))),
        ('_authority_crud_storage_v3()',
         '03b49b1da4f39d77c342c13fa7ace2484bdd08dee96972b856f50384b18ad42d',
         '612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8',jsonb_build_array(
            jsonb_build_array($before$ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b$before$,$after$43e4a6e24a8466fa3e120b316a0d2c37fe49b2eb966859cfca6b7e9a1abcf750$after$))),
        ('_authority_resource_manifest_projection_v1(text,integer)',
         'ce03129a884b8f6196ab06d19b87836f69166092923a18989208afbf97329e5b',
         '43e4a6e24a8466fa3e120b316a0d2c37fe49b2eb966859cfca6b7e9a1abcf750',jsonb_build_array(
            jsonb_build_array($before$ ), relation_check AS MATERIALIZED (
  SELECT EXISTS(
   SELECT (w.item->>'oid')::oid,w.item->>'mode'
   FROM jsonb_array_elements(frame.held_relations) AS w(item)
   EXCEPT
   SELECT h.relation,h.mode FROM held h
   WHERE h.locktype='relation' AND h.relation IS NOT NULL AND h.mode IS NOT NULL
  ) AS missing
 )
 -- EXCEPT treats NULLs as equal. The held side requires complete lock keys.
 -- Check relation first and only read advisory witnesses if every relation matches.
 SELECT r.missing,CASE WHEN r.missing THEN false ELSE EXISTS(
  SELECT (w.item->>'classid')::oid,(w.item->>'objid')::oid,(w.item->>'objsubid')::smallint,w.item->>'mode'
  FROM jsonb_array_elements(frame.held_advisory) AS w(item)
  EXCEPT
  SELECT h.classid,h.objid,h.objsubid,h.mode FROM held h
  WHERE h.locktype='advisory' AND h.classid IS NOT NULL AND h.objid IS NOT NULL
   AND h.objsubid IS NOT NULL AND h.mode IS NOT NULL
 ) END INTO relation_missing,advisory_missing FROM relation_check r;$before$,$after$ ), relation_check AS MATERIALIZED (
  SELECT EXISTS(SELECT FROM jsonb_array_elements(frame.held_relations) AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='relation'
    AND h.relation=(w.item->>'oid')::oid AND h.mode=w.item->>'mode'
    OFFSET 0)) AS missing
 )
 -- Сначала проверяем relation. OFFSET 0 сохраняет проверку каждого
 -- свидетеля до перехода к следующему по уже материализованному набору.
 SELECT r.missing,CASE WHEN r.missing THEN false ELSE
  EXISTS(SELECT FROM jsonb_array_elements(frame.held_advisory) AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='advisory'
    AND h.classid=(w.item->>'classid')::oid AND h.objid=(w.item->>'objid')::oid
    AND h.objsubid=(w.item->>'objsubid')::smallint AND h.mode=w.item->>'mode'
    OFFSET 0))
  END INTO relation_missing,advisory_missing FROM relation_check r;$after$)))
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid),p.proacl INTO STRICT original,definition,original_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'resource manifest lock witness predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'resource manifest lock witness edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource manifest lock witness intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        SELECT p.prosrc,p.proacl INTO STRICT installed_body,installed_acl
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF installed_body IS DISTINCT FROM body OR installed_acl IS DISTINCT FROM original_acl THEN
            RAISE EXCEPTION 'resource manifest lock witness installed function differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource manifest lock witness installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd
