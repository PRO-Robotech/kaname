-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- BEFORE sees base columns. The after-write comparison still includes the
-- full row with both PostgreSQL-generated columns already evaluated.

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
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','556df7fb5a0051830ec9bb04d1f4f43d72b654c0caeb0121a39c2126e25d9fe0','0bc9ef3ec93076437aef60fb74ca94884cb13ceaf89a2e57f4c9f22e612e17de',$edits$[
 [
  "'new',expected-'is_system','xmin',v_xmin",
  "'new',expected-ARRAY['is_system','owner_module_live'],'xmin',v_xmin"
 ],
 [
  "THEN expected-'is_system' END",
  "THEN expected-ARRAY['is_system','owner_module_live'] END"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_full_insert_v1(jsonb,jsonb)','bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e','790e00badc6f10b35e66ff10d26c0a96ad3b6f09121234bcdbb03f66769fe3a1',$edits$[
 [
  "'own_label_insert',expected-'is_system'",
  "'own_label_insert',expected-ARRAY['is_system','owner_module_live']"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_full_update_v1(jsonb,jsonb)','d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102','56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a',$edits$[
 [
  "'new',expected-'is_system','xmin',v_xmin",
  "'new',expected-ARRAY['is_system','owner_module_live'],'xmin',v_xmin"
 ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()','e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2','aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8',$edits$[
 [
  "command IS DISTINCT FROM to_jsonb(NEW)-'is_system'",
  "command IS DISTINCT FROM to_jsonb(NEW)-ARRAY['is_system','owner_module_live']"
 ],
 [
  "to_jsonb(OLD),to_jsonb(NEW)-'is_system',OLD.xmin::text",
  "to_jsonb(OLD),to_jsonb(NEW)-ARRAY['is_system','owner_module_live'],OLD.xmin::text"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5','1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491',$edits$[
 [
  "bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e",
  "790e00badc6f10b35e66ff10d26c0a96ad3b6f09121234bcdbb03f66769fe3a1"
 ],
 [
  "d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102",
  "56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a"
 ],
 [
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2",
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90','bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f',
         $cascade_edits$[
 [
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2",
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546','96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334',
         $cascade_edits$[
 [
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90",
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','d0e60e51b56c1f03d80743a8a5773bc2ad3c9ff6a014f8bac7d636db093d0e68','2a05c5afa8d2c4e2d07ba7f8f52f22e3b4915cbeb5c30325ff62a46e1349b229',
         $cascade_edits$[
 [
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2",
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8"
 ],
 [
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5",
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491"
 ],
 [
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90",
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f"
 ],
 [
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546",
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700','f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f',
         $cascade_edits$[
 [
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5",
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491"
 ],
 [
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546",
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','08d2c61d71e141c3fa1ee325e3211544bf5c90d5130076241acdb278039dc93b','366869b5752834bb410b96673f0567ba0f1eda828bef704475b164a57e55c184',
         $cascade_edits$[
 [
  "bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700",
  "f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f"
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','366869b5752834bb410b96673f0567ba0f1eda828bef704475b164a57e55c184','08d2c61d71e141c3fa1ee325e3211544bf5c90d5130076241acdb278039dc93b',
         $cascade_edits$[
 [
  "f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f",
  "bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f','bfaf795d9c7b64c6af307290b8ec1de6f09a5d09f6412e393d82e1db88188700',
         $cascade_edits$[
 [
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334",
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546"
 ],
 [
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491",
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','2a05c5afa8d2c4e2d07ba7f8f52f22e3b4915cbeb5c30325ff62a46e1349b229','d0e60e51b56c1f03d80743a8a5773bc2ad3c9ff6a014f8bac7d636db093d0e68',
         $cascade_edits$[
 [
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334",
  "44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546"
 ],
 [
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f",
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90"
 ],
 [
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491",
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5"
 ],
 [
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8",
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334','44c854dbef80d2dd2ef3ae1cf6e4b8d20ab96af203cb76baf46717d4142a4546',
         $cascade_edits$[
 [
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f",
  "8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f','8ecdcba41f3cf64b069ba6c202ad558912326100c30b8ace54d89d1115c7ed90',
         $cascade_edits$[
 [
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8",
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2"
 ]
]$cascade_edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491','1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5',$edits$[
 [
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8",
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2"
 ],
 [
  "56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a",
  "d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102"
 ],
 [
  "790e00badc6f10b35e66ff10d26c0a96ad3b6f09121234bcdbb03f66769fe3a1",
  "bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e"
 ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()','aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8','e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2',$edits$[
 [
  "to_jsonb(OLD),to_jsonb(NEW)-ARRAY['is_system','owner_module_live'],OLD.xmin::text",
  "to_jsonb(OLD),to_jsonb(NEW)-'is_system',OLD.xmin::text"
 ],
 [
  "command IS DISTINCT FROM to_jsonb(NEW)-ARRAY['is_system','owner_module_live']",
  "command IS DISTINCT FROM to_jsonb(NEW)-'is_system'"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_full_update_v1(jsonb,jsonb)','56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a','d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102',$edits$[
 [
  "'new',expected-ARRAY['is_system','owner_module_live'],'xmin',v_xmin",
  "'new',expected-'is_system','xmin',v_xmin"
 ]
]$edits$::jsonb),
        ('_authority_role_own_label_full_insert_v1(jsonb,jsonb)','790e00badc6f10b35e66ff10d26c0a96ad3b6f09121234bcdbb03f66769fe3a1','bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e',$edits$[
 [
  "'own_label_insert',expected-ARRAY['is_system','owner_module_live']",
  "'own_label_insert',expected-'is_system'"
 ]
]$edits$::jsonb),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','0bc9ef3ec93076437aef60fb74ca94884cb13ceaf89a2e57f4c9f22e612e17de','556df7fb5a0051830ec9bb04d1f4f43d72b654c0caeb0121a39c2126e25d9fe0',$edits$[
 [
  "THEN expected-ARRAY['is_system','owner_module_live'] END",
  "THEN expected-'is_system' END"
 ],
 [
  "'new',expected-ARRAY['is_system','owner_module_live'],'xmin',v_xmin",
  "'new',expected-'is_system','xmin',v_xmin"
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
