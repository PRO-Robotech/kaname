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
         'a3e49fe3179b3b6e372e4ca89868921d5d1f72b14c03d38e8b0e05b50958e0c2',
         '06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9',
         $before$bef76eca617b2b780f7dcfc0272f8587e86a476094f7b0dc217042413e001a9f$before$,$after$2e46a8aad94bf7d4cc1b99a69eb6b6225a70ebba2475275b180a62ce23a02c7c$after$),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '4fe5fb4b9182f84272b8f2e1ce733eff59e664a8a767a7e2c4bccabdcbd42128',
         '99899952eacfad6e20f8f25f5c218d9832dd7a1cd15bc90c2b863a137253015b',
         $before$a3e49fe3179b3b6e372e4ca89868921d5d1f72b14c03d38e8b0e05b50958e0c2$before$,$after$06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9$after$)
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
         '99899952eacfad6e20f8f25f5c218d9832dd7a1cd15bc90c2b863a137253015b',
         '4fe5fb4b9182f84272b8f2e1ce733eff59e664a8a767a7e2c4bccabdcbd42128',
         $before$06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9$before$,$after$a3e49fe3179b3b6e372e4ca89868921d5d1f72b14c03d38e8b0e05b50958e0c2$after$),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '06550aa881cefd71cf56ec55cee70a9f4c1982cd8d8bc6ceaad86a20872ce2c9',
         'a3e49fe3179b3b6e372e4ca89868921d5d1f72b14c03d38e8b0e05b50958e0c2',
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
