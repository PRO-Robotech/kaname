-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The signed User metadata executor accepts ordinary patches without an
-- access_labels key. Selected access labels keep their independent validation.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $user_metadata$
DECLARE
    item record;
    fn regprocedure;
    body text;
    definition text;
    marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_metadata_user_patch_images_v1(jsonb,jsonb)',
         'bef76eca617b2b780f7dcfc0272f8587e86a476094f7b0dc217042413e001a9f',
         '2e46a8aad94bf7d4cc1b99a69eb6b6225a70ebba2475275b180a62ce23a02c7c',
         $before$OR kaname.access_labels_valid_v1(p_patch->'access_labels') IS DISTINCT FROM true$before$,$after$OR (p_patch ? 'access_labels' AND kaname.access_labels_valid_v1(p_patch->'access_labels') IS DISTINCT FROM true)$after$),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81',
         'ae376a681b452a4e2ca8636dd536b039be4f9914f4974b43c764f98e910a51fe',
         $before$bef76eca617b2b780f7dcfc0272f8587e86a476094f7b0dc217042413e001a9f$before$,$after$2e46a8aad94bf7d4cc1b99a69eb6b6225a70ebba2475275b180a62ce23a02c7c$after$),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '36d5d4079ed005643d8ef3770a4a74869fef52d8f894198b3285b134aa7e85ff',
         '55aa34c5cb3d324ead4d9d45fa1fd1858f0197c092f1ed2ae691316ee3459294',
         $before$8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81$before$,$after$ae376a681b452a4e2ca8636dd536b039be4f9914f4974b43c764f98e910a51fe$after$)
    ) patch(signature,previous,installed,needle,replacement) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT body,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(body)-octet_length(replace(body,item.needle,''))<>octet_length(item.needle)
            OR octet_length(definition)-octet_length(replace(definition,body,''))<>octet_length(body) THEN
            RAISE EXCEPTION 'user metadata predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        marker:=substring(left(definition,strpos(definition,body)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||body||marker)=0 THEN
            RAISE EXCEPTION 'user metadata body boundary differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||body||marker,quote_literal(replace(body,item.needle,item.replacement)));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user metadata installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$user_metadata$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $user_metadata$
DECLARE
    item record;
    fn regprocedure;
    body text;
    definition text;
    marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '55aa34c5cb3d324ead4d9d45fa1fd1858f0197c092f1ed2ae691316ee3459294',
         '36d5d4079ed005643d8ef3770a4a74869fef52d8f894198b3285b134aa7e85ff',
         $before$ae376a681b452a4e2ca8636dd536b039be4f9914f4974b43c764f98e910a51fe$before$,$after$8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81$after$),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ae376a681b452a4e2ca8636dd536b039be4f9914f4974b43c764f98e910a51fe',
         '8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81',
         $before$2e46a8aad94bf7d4cc1b99a69eb6b6225a70ebba2475275b180a62ce23a02c7c$before$,$after$bef76eca617b2b780f7dcfc0272f8587e86a476094f7b0dc217042413e001a9f$after$),
        ('_authority_metadata_user_patch_images_v1(jsonb,jsonb)',
         '2e46a8aad94bf7d4cc1b99a69eb6b6225a70ebba2475275b180a62ce23a02c7c',
         'bef76eca617b2b780f7dcfc0272f8587e86a476094f7b0dc217042413e001a9f',
         $before$OR (p_patch ? 'access_labels' AND kaname.access_labels_valid_v1(p_patch->'access_labels') IS DISTINCT FROM true)$before$,$after$OR kaname.access_labels_valid_v1(p_patch->'access_labels') IS DISTINCT FROM true$after$)
    ) patch(signature,previous,installed,needle,replacement) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT body,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(body)-octet_length(replace(body,item.needle,''))<>octet_length(item.needle)
            OR octet_length(definition)-octet_length(replace(definition,body,''))<>octet_length(body) THEN
            RAISE EXCEPTION 'user metadata predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        marker:=substring(left(definition,strpos(definition,body)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||body||marker)=0 THEN
            RAISE EXCEPTION 'user metadata body boundary differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||body||marker,quote_literal(replace(body,item.needle,item.replacement)));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user metadata installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$user_metadata$;
-- +goose StatementEnd
