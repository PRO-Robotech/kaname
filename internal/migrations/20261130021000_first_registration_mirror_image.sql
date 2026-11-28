-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Freeze protected labels in the canonical first mirror image before sequence reservation.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_registration_direct_program_v2(jsonb,jsonb,timestamptz)',
         '89e76fe747ba97a46120af7c1548b02835beba9e19618fb03b0add94bf3c434c',
         'eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8',
         jsonb_build_array(
          jsonb_build_array($was$ work:=work+(mirror_result->>'work')::integer;$was$,$becomes$ IF p_certificate ? 'initial_access_labels' THEN
  -- Both copies feed the same physical INSERT: the resulting mirror and the
  -- mandatory first step image. Only the owner certificate supplies labels.
  IF p_before->'mirror' IS DISTINCT FROM 'null'::jsonb
   OR p_certificate->'versionless' IS DISTINCT FROM 'false'::jsonb
   OR kaname.access_labels_valid_v1(p_certificate->'initial_access_labels') IS DISTINCT FROM true
   OR p_certificate->'initial_access_labels'='{}'::jsonb
   OR mirror_result->'applied' IS DISTINCT FROM 'true'::jsonb
   OR mirror_result->'projection_unchanged' IS DISTINCT FROM 'false'::jsonb
   OR mirror_result#>'{mirror,access_labels}' IS DISTINCT FROM '{}'::jsonb
   OR mirror_result#>'{mirror,object_type}' IS DISTINCT FROM p_certificate->'object_type'
   OR mirror_result#>'{mirror,object_id}' IS DISTINCT FROM p_certificate->'object_id'
   OR mirror_result#>'{mirror,updated_at}' IS DISTINCT FROM to_jsonb(p_transaction_at)
   OR mirror_result#>'{images,0}' IS DISTINCT FROM jsonb_build_object('table','resource_mirror',
    'operation','INSERT','old',NULL,'new',mirror_result->'mirror','required',true) THEN
   RAISE EXCEPTION 'protected registration requires an absent mirror and its first INSERT'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_labels_shape';
  END IF;
  mirror_result:=jsonb_set(mirror_result,'{mirror,access_labels}',p_certificate->'initial_access_labels',false);
  mirror_result:=jsonb_set(mirror_result,'{images,0,new}',mirror_result->'mirror',false);
 END IF;
 work:=work+(mirror_result->>'work')::integer;$becomes$))),
        ('_authority_resource_registration_binding_wait_v2(jsonb,jsonb,integer)',
         '5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5',
         '4eb8a282de3649e19541dd942c12c66d6971a36ab9978b24d187782d422b4b58',
         jsonb_build_array(
          jsonb_build_array($was$DECLARE proof jsonb;invoker oid;key_value text;insert_needed boolean;field_name text;$was$,$becomes$DECLARE proof jsonb;invoker oid;key_value text;insert_needed boolean;field_name text;
 read_cost integer:=16;$becomes$),
          jsonb_build_array($was$ IF p_reads IS NULL OR p_reads<16 OR p_reads>4096 THEN$was$,$becomes$ IF p_certificate ? 'initial_access_labels' THEN read_cost:=read_cost+1;END IF;
 IF p_reads IS NULL OR p_reads<read_cost OR p_reads>4096 THEN$becomes$),
          jsonb_build_array($was$ invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$was$,$becomes$ invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);
 IF p_certificate ? 'initial_access_labels' AND
  has_column_privilege(invoker,'kaname.resource_mirror','access_labels','INSERT') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'initial resource mirror labels require runtime INSERT privilege' USING ERRCODE='42501';
 END IF;$becomes$),
          jsonb_build_array($was$'objsubid',2,'mode','ExclusiveLock')),16;$was$,$becomes$'objsubid',2,'mode','ExclusiveLock')),read_cost;$becomes$))),
        ('_authority_crud_storage_v3()',
         '6d4d18f55f8e97b92e6cf08a5972e76f3eb4f22d4cc10fead2dad3592027958f',
         '7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907',
         jsonb_build_array(
          jsonb_build_array($was$89e76fe747ba97a46120af7c1548b02835beba9e19618fb03b0add94bf3c434c$was$,$becomes$eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8$becomes$),
          jsonb_build_array($was$5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5$was$,$becomes$4eb8a282de3649e19541dd942c12c66d6971a36ab9978b24d187782d422b4b58$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'ef9f219a3d0cad169b23729dce34495e10770148af5272403bd55bc29502c059',
         '2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b',
         jsonb_build_array(
          jsonb_build_array($was$6d4d18f55f8e97b92e6cf08a5972e76f3eb4f22d4cc10fead2dad3592027958f$was$,$becomes$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '776fd79ff7bb0a29ed7d860ed93078b8b6a7fd5523ec790acc87480f9117e7af',
         '57139a7197fa7468c4d2e988eb429e4f3ca1c3226cb0bd62fcaba4428b785300',
         jsonb_build_array(
          jsonb_build_array($was$6d4d18f55f8e97b92e6cf08a5972e76f3eb4f22d4cc10fead2dad3592027958f$was$,$becomes$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$becomes$),
          jsonb_build_array($was$ef9f219a3d0cad169b23729dce34495e10770148af5272403bd55bc29502c059$was$,$becomes$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '03675b11ba69a82604fee00c0fddca5fc3d0d28ac079295eb1eafa4db87667e6',
         '685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2',
         jsonb_build_array(
          jsonb_build_array($was$ef9f219a3d0cad169b23729dce34495e10770148af5272403bd55bc29502c059$was$,$becomes$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '7c8826db4f48e267c397895b19d22451c6cf3441da79a354eaa199fb93d2f100',
         '820b3137568529b403371c41d865679b61c21d7259a580d01fcfbc223376a291',
         jsonb_build_array(
          jsonb_build_array($was$03675b11ba69a82604fee00c0fddca5fc3d0d28ac079295eb1eafa4db87667e6$was$,$becomes$685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration mirror image predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration mirror image replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration mirror image body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration mirror image installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration mirror image storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '820b3137568529b403371c41d865679b61c21d7259a580d01fcfbc223376a291',
         '7c8826db4f48e267c397895b19d22451c6cf3441da79a354eaa199fb93d2f100',
         jsonb_build_array(
          jsonb_build_array($was$685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2$was$,$becomes$03675b11ba69a82604fee00c0fddca5fc3d0d28ac079295eb1eafa4db87667e6$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '685190f23ba1fe07e82fee997cc84f587eb25a74d9561522aa05e638080afdf2',
         '03675b11ba69a82604fee00c0fddca5fc3d0d28ac079295eb1eafa4db87667e6',
         jsonb_build_array(
          jsonb_build_array($was$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$was$,$becomes$ef9f219a3d0cad169b23729dce34495e10770148af5272403bd55bc29502c059$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '57139a7197fa7468c4d2e988eb429e4f3ca1c3226cb0bd62fcaba4428b785300',
         '776fd79ff7bb0a29ed7d860ed93078b8b6a7fd5523ec790acc87480f9117e7af',
         jsonb_build_array(
          jsonb_build_array($was$2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b$was$,$becomes$ef9f219a3d0cad169b23729dce34495e10770148af5272403bd55bc29502c059$becomes$),
          jsonb_build_array($was$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$was$,$becomes$6d4d18f55f8e97b92e6cf08a5972e76f3eb4f22d4cc10fead2dad3592027958f$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '2740a3be393e90a40d84a6a5586ac12452c7441c4f8bdeb933686170e0493d5b',
         'ef9f219a3d0cad169b23729dce34495e10770148af5272403bd55bc29502c059',
         jsonb_build_array(
          jsonb_build_array($was$7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907$was$,$becomes$6d4d18f55f8e97b92e6cf08a5972e76f3eb4f22d4cc10fead2dad3592027958f$becomes$))),
        ('_authority_crud_storage_v3()',
         '7d66f571c2c8377f6ed10b288cc0ad54c69bb1cbb5ed1e6cdbf51f455bcf9907',
         '6d4d18f55f8e97b92e6cf08a5972e76f3eb4f22d4cc10fead2dad3592027958f',
         jsonb_build_array(
          jsonb_build_array($was$4eb8a282de3649e19541dd942c12c66d6971a36ab9978b24d187782d422b4b58$was$,$becomes$5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5$becomes$),
          jsonb_build_array($was$eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8$was$,$becomes$89e76fe747ba97a46120af7c1548b02835beba9e19618fb03b0add94bf3c434c$becomes$))),
        ('_authority_resource_registration_binding_wait_v2(jsonb,jsonb,integer)',
         '4eb8a282de3649e19541dd942c12c66d6971a36ab9978b24d187782d422b4b58',
         '5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5',
         jsonb_build_array(
          jsonb_build_array($was$'objsubid',2,'mode','ExclusiveLock')),read_cost;$was$,$becomes$'objsubid',2,'mode','ExclusiveLock')),16;$becomes$),
          jsonb_build_array($was$ invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);
 IF p_certificate ? 'initial_access_labels' AND
  has_column_privilege(invoker,'kaname.resource_mirror','access_labels','INSERT') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'initial resource mirror labels require runtime INSERT privilege' USING ERRCODE='42501';
 END IF;$was$,$becomes$ invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);$becomes$),
          jsonb_build_array($was$ IF p_certificate ? 'initial_access_labels' THEN read_cost:=read_cost+1;END IF;
 IF p_reads IS NULL OR p_reads<read_cost OR p_reads>4096 THEN$was$,$becomes$ IF p_reads IS NULL OR p_reads<16 OR p_reads>4096 THEN$becomes$),
          jsonb_build_array($was$DECLARE proof jsonb;invoker oid;key_value text;insert_needed boolean;field_name text;
 read_cost integer:=16;$was$,$becomes$DECLARE proof jsonb;invoker oid;key_value text;insert_needed boolean;field_name text;$becomes$))),
        ('_authority_resource_registration_direct_program_v2(jsonb,jsonb,timestamptz)',
         'eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8',
         '89e76fe747ba97a46120af7c1548b02835beba9e19618fb03b0add94bf3c434c',
         jsonb_build_array(
          jsonb_build_array($was$ IF p_certificate ? 'initial_access_labels' THEN
  -- Both copies feed the same physical INSERT: the resulting mirror and the
  -- mandatory first step image. Only the owner certificate supplies labels.
  IF p_before->'mirror' IS DISTINCT FROM 'null'::jsonb
   OR p_certificate->'versionless' IS DISTINCT FROM 'false'::jsonb
   OR kaname.access_labels_valid_v1(p_certificate->'initial_access_labels') IS DISTINCT FROM true
   OR p_certificate->'initial_access_labels'='{}'::jsonb
   OR mirror_result->'applied' IS DISTINCT FROM 'true'::jsonb
   OR mirror_result->'projection_unchanged' IS DISTINCT FROM 'false'::jsonb
   OR mirror_result#>'{mirror,access_labels}' IS DISTINCT FROM '{}'::jsonb
   OR mirror_result#>'{mirror,object_type}' IS DISTINCT FROM p_certificate->'object_type'
   OR mirror_result#>'{mirror,object_id}' IS DISTINCT FROM p_certificate->'object_id'
   OR mirror_result#>'{mirror,updated_at}' IS DISTINCT FROM to_jsonb(p_transaction_at)
   OR mirror_result#>'{images,0}' IS DISTINCT FROM jsonb_build_object('table','resource_mirror',
    'operation','INSERT','old',NULL,'new',mirror_result->'mirror','required',true) THEN
   RAISE EXCEPTION 'protected registration requires an absent mirror and its first INSERT'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_labels_shape';
  END IF;
  mirror_result:=jsonb_set(mirror_result,'{mirror,access_labels}',p_certificate->'initial_access_labels',false);
  mirror_result:=jsonb_set(mirror_result,'{images,0,new}',mirror_result->'mirror',false);
 END IF;
 work:=work+(mirror_result->>'work')::integer;$was$,$becomes$ work:=work+(mirror_result->>'work')::integer;$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration mirror image predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration mirror image replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration mirror image body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration mirror image installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration mirror image storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
