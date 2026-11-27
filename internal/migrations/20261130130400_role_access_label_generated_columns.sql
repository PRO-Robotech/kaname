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
        ('_authority_crud_storage_v3()','72dce5250d29f63aec5852cfc56c84b80c841f78c440dba7abfdb92c8796d54f','828db807d1f92776367dc5200ac4ade26dec02c656b5f89ff6fdca29e78e1578',
         $cascade_edits$[
 [
  "e0a209cab7007e1c6b165cb42a4d8c0f8aa5c1aac2c3eefbbf126dc982c47ce2",
  "aa0a6c18307e165cd2079363f25637ebd289a632bbcc19ce72393203327a40b8"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','23758a7bab39d13c9455609ab44c837e8fe47eff35d4834f796650be8b4580d3','690c5cda2e6d168f37743fde78c613a52ac151aae73757382fb6a248321ae0e6',
         $cascade_edits$[
 [
  "72dce5250d29f63aec5852cfc56c84b80c841f78c440dba7abfdb92c8796d54f",
  "828db807d1f92776367dc5200ac4ade26dec02c656b5f89ff6fdca29e78e1578"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','fb18c3d1548f556a1a7ba8e787f2f7adf4db37485a8c094a81ffb8f5703b8f67','7f679915913981168e830d329da62158477ed8c65e835af8bd4361c37c808fde',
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
  "72dce5250d29f63aec5852cfc56c84b80c841f78c440dba7abfdb92c8796d54f",
  "828db807d1f92776367dc5200ac4ade26dec02c656b5f89ff6fdca29e78e1578"
 ],
 [
  "23758a7bab39d13c9455609ab44c837e8fe47eff35d4834f796650be8b4580d3",
  "690c5cda2e6d168f37743fde78c613a52ac151aae73757382fb6a248321ae0e6"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','239fa7a4f6b0bcc6e89e08a34e54d11791adc66ffbcb4049ee9072029270f7ba','93cb69d9ebbc71aaa64119fdd1a287d754b6ece7d521340c17a34df88f7bf922',
         $cascade_edits$[
 [
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5",
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491"
 ],
 [
  "23758a7bab39d13c9455609ab44c837e8fe47eff35d4834f796650be8b4580d3",
  "690c5cda2e6d168f37743fde78c613a52ac151aae73757382fb6a248321ae0e6"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','c6142c57d9d11c03df9ea188ceebcbedbf33bfc11b17348ca29471afbd70af75','016947805442959d8d51d57d8bb388f5a9dcba8289417b1a2e5086427fd22a36',
         $cascade_edits$[
 [
  "239fa7a4f6b0bcc6e89e08a34e54d11791adc66ffbcb4049ee9072029270f7ba",
  "93cb69d9ebbc71aaa64119fdd1a287d754b6ece7d521340c17a34df88f7bf922"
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','016947805442959d8d51d57d8bb388f5a9dcba8289417b1a2e5086427fd22a36','c6142c57d9d11c03df9ea188ceebcbedbf33bfc11b17348ca29471afbd70af75',
         $cascade_edits$[
 [
  "93cb69d9ebbc71aaa64119fdd1a287d754b6ece7d521340c17a34df88f7bf922",
  "239fa7a4f6b0bcc6e89e08a34e54d11791adc66ffbcb4049ee9072029270f7ba"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','93cb69d9ebbc71aaa64119fdd1a287d754b6ece7d521340c17a34df88f7bf922','239fa7a4f6b0bcc6e89e08a34e54d11791adc66ffbcb4049ee9072029270f7ba',
         $cascade_edits$[
 [
  "690c5cda2e6d168f37743fde78c613a52ac151aae73757382fb6a248321ae0e6",
  "23758a7bab39d13c9455609ab44c837e8fe47eff35d4834f796650be8b4580d3"
 ],
 [
  "1c2960bb7f4005079d0670831df40bfbdfca6504f07b308ec5d19e039ecf4491",
  "1cdee874721cd15d00dd20e1031fd90e2c74bd45bfcffb453e94e933acd7f6a5"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','7f679915913981168e830d329da62158477ed8c65e835af8bd4361c37c808fde','fb18c3d1548f556a1a7ba8e787f2f7adf4db37485a8c094a81ffb8f5703b8f67',
         $cascade_edits$[
 [
  "690c5cda2e6d168f37743fde78c613a52ac151aae73757382fb6a248321ae0e6",
  "23758a7bab39d13c9455609ab44c837e8fe47eff35d4834f796650be8b4580d3"
 ],
 [
  "828db807d1f92776367dc5200ac4ade26dec02c656b5f89ff6fdca29e78e1578",
  "72dce5250d29f63aec5852cfc56c84b80c841f78c440dba7abfdb92c8796d54f"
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
        ('_authority_full_contract_storage_v3()','690c5cda2e6d168f37743fde78c613a52ac151aae73757382fb6a248321ae0e6','23758a7bab39d13c9455609ab44c837e8fe47eff35d4834f796650be8b4580d3',
         $cascade_edits$[
 [
  "828db807d1f92776367dc5200ac4ade26dec02c656b5f89ff6fdca29e78e1578",
  "72dce5250d29f63aec5852cfc56c84b80c841f78c440dba7abfdb92c8796d54f"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','828db807d1f92776367dc5200ac4ade26dec02c656b5f89ff6fdca29e78e1578','72dce5250d29f63aec5852cfc56c84b80c841f78c440dba7abfdb92c8796d54f',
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
