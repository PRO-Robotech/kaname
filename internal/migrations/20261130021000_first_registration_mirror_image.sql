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
         '623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1',
         '13343bfe9eb1cdf52bdfaa142fc3c5ee1c057d28a0c8a198dec996d91a8ead81',
         jsonb_build_array(
          jsonb_build_array($was$89e76fe747ba97a46120af7c1548b02835beba9e19618fb03b0add94bf3c434c$was$,$becomes$eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8$becomes$),
          jsonb_build_array($was$5390aa55672e01ecc1d5fa7d14af5449a7169836f173e5ef4af9802dedbd55c5$was$,$becomes$4eb8a282de3649e19541dd942c12c66d6971a36ab9978b24d187782d422b4b58$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a',
         '14a5d3c3a076596678152a0f9f85bf4da5096095f3dfdcfc8f4ec3e586cd4333',
         jsonb_build_array(
          jsonb_build_array($was$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$was$,$becomes$13343bfe9eb1cdf52bdfaa142fc3c5ee1c057d28a0c8a198dec996d91a8ead81$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '033e6f137dae1dbe78ea06d2f235ce881a44e53511cf0e32c086cd3f21bfd1ff',
         'fcad9ede7c1a2af9585018bc7cabed3322bbd0d554ba88b8588513a2b4075c87',
         jsonb_build_array(
          jsonb_build_array($was$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$was$,$becomes$13343bfe9eb1cdf52bdfaa142fc3c5ee1c057d28a0c8a198dec996d91a8ead81$becomes$),
          jsonb_build_array($was$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$was$,$becomes$14a5d3c3a076596678152a0f9f85bf4da5096095f3dfdcfc8f4ec3e586cd4333$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c',
         '7b20f0e4511fda4e0b99cccd30bc276bcc9e8d7b56f39f8719acda87f5e766cf',
         jsonb_build_array(
          jsonb_build_array($was$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$was$,$becomes$14a5d3c3a076596678152a0f9f85bf4da5096095f3dfdcfc8f4ec3e586cd4333$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'c0128f29b076843bdb78b7cfd480b0d0b1b8294506d160363fcf7b387c5b9952',
         '14b908c11047d88ea03d701d9c731c2baa72d93b21cf06e0d7a747c1d881de38',
         jsonb_build_array(
          jsonb_build_array($was$373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c$was$,$becomes$7b20f0e4511fda4e0b99cccd30bc276bcc9e8d7b56f39f8719acda87f5e766cf$becomes$)))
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
         '14b908c11047d88ea03d701d9c731c2baa72d93b21cf06e0d7a747c1d881de38',
         'c0128f29b076843bdb78b7cfd480b0d0b1b8294506d160363fcf7b387c5b9952',
         jsonb_build_array(
          jsonb_build_array($was$7b20f0e4511fda4e0b99cccd30bc276bcc9e8d7b56f39f8719acda87f5e766cf$was$,$becomes$373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '7b20f0e4511fda4e0b99cccd30bc276bcc9e8d7b56f39f8719acda87f5e766cf',
         '373a625d303b5b1ca3c7121dc3d43b221fc06add62ba5340beb138bc45f4784c',
         jsonb_build_array(
          jsonb_build_array($was$14a5d3c3a076596678152a0f9f85bf4da5096095f3dfdcfc8f4ec3e586cd4333$was$,$becomes$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'fcad9ede7c1a2af9585018bc7cabed3322bbd0d554ba88b8588513a2b4075c87',
         '033e6f137dae1dbe78ea06d2f235ce881a44e53511cf0e32c086cd3f21bfd1ff',
         jsonb_build_array(
          jsonb_build_array($was$14a5d3c3a076596678152a0f9f85bf4da5096095f3dfdcfc8f4ec3e586cd4333$was$,$becomes$190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a$becomes$),
          jsonb_build_array($was$13343bfe9eb1cdf52bdfaa142fc3c5ee1c057d28a0c8a198dec996d91a8ead81$was$,$becomes$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '14a5d3c3a076596678152a0f9f85bf4da5096095f3dfdcfc8f4ec3e586cd4333',
         '190cab7605391d2252a59f3c6c4ea6b504749106d5f6a85744db2deae1b7d28a',
         jsonb_build_array(
          jsonb_build_array($was$13343bfe9eb1cdf52bdfaa142fc3c5ee1c057d28a0c8a198dec996d91a8ead81$was$,$becomes$623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1$becomes$))),
        ('_authority_crud_storage_v3()',
         '13343bfe9eb1cdf52bdfaa142fc3c5ee1c057d28a0c8a198dec996d91a8ead81',
         '623fb65a7c4eec0556bc028459fef23d81d51a691defdbe7a3acc54f9e681af1',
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
