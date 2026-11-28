-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The enrolled first-registration program also holds ordinary label and
-- hierarchy effects. Only concrete protected keys require Apply authority.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;original text;replacement text;definition text;marker text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration Grant migration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281','63f1a8f5529ef56d60c336786fda3a0da227bdf65740b53ac40fb34b3712896d',
   jsonb_build_array(jsonb_build_array($old$  OR intent->'InitialAccessLabels'='{}'::jsonb
  OR jsonb_typeof(p_envelope->'initial_issuer_population')$old$,$new$  OR jsonb_typeof(p_envelope->'initial_issuer_population')$new$),
   jsonb_build_array($old$first registration executor requires protected NEW and all source holds$old$,$new$first registration executor requires canonical NEW and all source holds$new$))),
  ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e','122acc7165f45fb094efefa63fdd9536f5232efea456eb0acd8fd8c4fd438b7b',
   jsonb_build_array(jsonb_build_array($old$  OR kaname.access_labels_valid_v1(p_intent->'InitialAccessLabels') IS DISTINCT FROM true
  OR p_intent->'InitialAccessLabels'='{}'::jsonb THEN$old$,$new$  OR kaname.access_labels_valid_v1(p_intent->'InitialAccessLabels') IS DISTINCT FROM true THEN$new$))),
  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f','2124b46aa6180daceb6cd88a8e113044c2e38cbc3200a57dfde4e2ea85fd009b',
   jsonb_build_array(jsonb_build_array($old$   AND m0.registration_certificate->'initial_access_labels'<>'{}'::jsonb
   AND m0.registration_certificate->'initial_access_labels'=m0.intent->'InitialAccessLabels'$old$,$new$   AND m0.registration_certificate->'initial_access_labels'=m0.intent->'InitialAccessLabels'$new$),
   jsonb_build_array($old$OR jsonb_typeof(c->'initial_access_labels') IS DISTINCT FROM 'object' OR c->'initial_access_labels'='{}'::jsonb$old$,$new$OR jsonb_typeof(c->'initial_access_labels') IS DISTINCT FROM 'object'$new$))),
  ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f','71ce5b502cb941ca16e69d5e2571f1334699eb71be8118445e6dfc3631c7c22d',
   jsonb_build_array(jsonb_build_array($old$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object' OR cert->'initial_access_labels'='{}'::jsonb$old$,$new$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object'$new$))),
  ('_authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)','7e46ffab30397b9836b2535d8da7de4c08706fc6605f518ac2ef5a4458112037','0a3b270a147c11b155fba003b2453baacbcf605f60601e85607879460864a3e4',
   jsonb_build_array(jsonb_build_array($old$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object' OR cert->'initial_access_labels'='{}'::jsonb$old$,$new$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object'$new$))),
  ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826','997397170ca4e4139ab566a46d9204388714544454c23d1827ed37ef9ee9e12b',
   jsonb_build_array(jsonb_build_array($old$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true OR labels='{}'::jsonb$old$,$new$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true$new$),
   jsonb_build_array($old$ -- Учтены одна строка manifest, две строки каталога таблиц, одна запись receipt.
 -- SHARE защищает отсутствие перекрывающегося определения и поколения значений.
 PERFORM kaname._authority_role_move_copy_registry_hold_v1();
 SELECT count(*)::integer INTO label_count FROM jsonb_object_keys(labels);$old$,$new$ -- Keep the common absence/named census. Definition and Apply source
 -- waits are needed only for concrete protected keys.
 SELECT count(*)::integer INTO label_count FROM jsonb_object_keys(labels);
 IF label_count>0 THEN
  PERFORM kaname._authority_role_move_copy_registry_hold_v1();
 END IF;$new$),
   jsonb_build_array($old$ sources:=kaname._authority_resource_access_label_sources_hold_v1('service_account',actor,requirements,
  p_rows-named_rows-used_rows,p_reads-named_reads-used_reads);$old$,$new$ IF label_count=0 THEN
  sources:=jsonb_build_object('actor',jsonb_build_object('type','service_account','id',actor),
   'sources','{}'::jsonb,'source_count',0,'rows',0,'reads',0);
 ELSE
  sources:=kaname._authority_resource_access_label_sources_hold_v1('service_account',actor,requirements,
   p_rows-named_rows-used_rows,p_reads-named_reads-used_reads);
 END IF;$new$))),
  ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3','0cf6ef50b5458dfc81863a1a44162c46813399037d11a407940daba80783b4ac',
   jsonb_build_array(jsonb_build_array($old$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true OR labels='{}'::jsonb$old$,$new$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true$new$),
   jsonb_build_array($old$jsonb_array_length(requirements) NOT BETWEEN 1 AND 64$old$,$new$jsonb_array_length(requirements)>64$new$))),
  ('_authority_resource_registration_intent_certificate_v2(jsonb,jsonb,jsonb,jsonb)','be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091','55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5',
   jsonb_build_array(jsonb_build_array($old$ -- Метки относятся к намерению и каноническому NEW. Программа физической
 -- записи остаётся прежней до реализации Apply и Grant.$old$,$new$ -- A present protected-label object marks the enrolled first-registration
 -- program. An empty protected map still requires a held Grant census.$new$),
   jsonb_build_array($old$   OR intent->'InitialAccessLabels'='{}'::jsonb
   OR scope_result->'old_scopes'$old$,$new$   OR (intent->'InitialAccessLabels'='{}'::jsonb AND
       NOT (p_envelope ?& ARRAY['initial_issuer_population','initial_source_holds']))
   OR scope_result->'old_scopes'$new$))),
  ('_authority_resource_registration_direct_program_v2(jsonb,jsonb,timestamptz)','eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8','90fd7246795b92245d65dc96a1bff75b750bbd07eea2d8c771ecbab4bbf14998',
   jsonb_build_array(jsonb_build_array($old$   OR p_certificate->'initial_access_labels'='{}'::jsonb
   OR mirror_result->'applied'$old$,$new$   OR mirror_result->'applied'$new$))),
  ('_authority_resource_first_registration_mirror_origin_v1()','c799efb606ebb9dba1927d62c054c53f4ae4c0062f4ccfe42a72e5586cace8ba','83e17aa04292b13f4c7dfe8eb11474b2c2149730ef0a17f335f881b7e15ff781',
   jsonb_build_array(jsonb_build_array($old$OR kaname.access_labels_valid_v1(frame.cert->'initial_access_labels') IS DISTINCT FROM true OR frame.cert->'initial_access_labels'='{}'::jsonb$old$,$new$OR kaname.access_labels_valid_v1(frame.cert->'initial_access_labels') IS DISTINCT FROM true$new$))),
  ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)','4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32','4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d',
   jsonb_build_array(jsonb_build_array($old$ IF current_result.predicate_protections IS DISTINCT FROM predicates->'protections' THEN
  RAISE EXCEPTION 'registration current predicate maximum changed' USING ERRCODE='P1034';END IF;
 SELECT * INTO STRICT authority_result$old$,$new$ IF current_result.predicate_protections IS DISTINCT FROM predicates->'protections' THEN
  RAISE EXCEPTION 'registration current predicate maximum changed' USING ERRCODE='P1034';END IF;
 -- Use the closed direct program and exact source reread. A first FULL
 -- project mirror insert must go through the enrolled first-registration
 -- certificate, including when the protected map is empty. An equal or stale
 -- program with no registration effect keeps its existing replay behavior.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels') THEN
  RAISE EXCEPTION 'initial resource registration requires an enrolled Grant decision'
   USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_grant_required';
 END IF;
 SELECT * INTO STRICT authority_result$new$))),
  ('_authority_resource_first_registration_surface_v1(oid)','08ef309a12ad2b3ef195b7bf1dfd8c39c9bae34add43ab7248251d5b845d2549','ac387f8aac2b0f5380289c785f5db38f3f5f36d0d6bc1d017b41b655b457a4d3',
   jsonb_build_array(jsonb_build_array($old$277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281$old$,$new$63f1a8f5529ef56d60c336786fda3a0da227bdf65740b53ac40fb34b3712896d$new$),
   jsonb_build_array($old$099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e$old$,$new$122acc7165f45fb094efefa63fdd9536f5232efea456eb0acd8fd8c4fd438b7b$new$),
   jsonb_build_array($old$0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f$old$,$new$2124b46aa6180daceb6cd88a8e113044c2e38cbc3200a57dfde4e2ea85fd009b$new$))),
  ('_authority_crud_storage_v3()','2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa','f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a',
   jsonb_build_array(jsonb_build_array($old$277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281$old$,$new$63f1a8f5529ef56d60c336786fda3a0da227bdf65740b53ac40fb34b3712896d$new$),
   jsonb_build_array($old$099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e$old$,$new$122acc7165f45fb094efefa63fdd9536f5232efea456eb0acd8fd8c4fd438b7b$new$),
   jsonb_build_array($old$0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f$old$,$new$2124b46aa6180daceb6cd88a8e113044c2e38cbc3200a57dfde4e2ea85fd009b$new$),
   jsonb_build_array($old$d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f$old$,$new$71ce5b502cb941ca16e69d5e2571f1334699eb71be8118445e6dfc3631c7c22d$new$),
   jsonb_build_array($old$7e46ffab30397b9836b2535d8da7de4c08706fc6605f518ac2ef5a4458112037$old$,$new$0a3b270a147c11b155fba003b2453baacbcf605f60601e85607879460864a3e4$new$),
   jsonb_build_array($old$f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826$old$,$new$997397170ca4e4139ab566a46d9204388714544454c23d1827ed37ef9ee9e12b$new$),
   jsonb_build_array($old$ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3$old$,$new$0cf6ef50b5458dfc81863a1a44162c46813399037d11a407940daba80783b4ac$new$),
   jsonb_build_array($old$be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091$old$,$new$55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5$new$),
   jsonb_build_array($old$eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8$old$,$new$90fd7246795b92245d65dc96a1bff75b750bbd07eea2d8c771ecbab4bbf14998$new$),
   jsonb_build_array($old$c799efb606ebb9dba1927d62c054c53f4ae4c0062f4ccfe42a72e5586cace8ba$old$,$new$83e17aa04292b13f4c7dfe8eb11474b2c2149730ef0a17f335f881b7e15ff781$new$),
   jsonb_build_array($old$4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32$old$,$new$4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d$new$),
   jsonb_build_array($old$08ef309a12ad2b3ef195b7bf1dfd8c39c9bae34add43ab7248251d5b845d2549$old$,$new$ac387f8aac2b0f5380289c785f5db38f3f5f36d0d6bc1d017b41b655b457a4d3$new$))),
  ('_authority_full_contract_storage_v3()','c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728','f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b',
   jsonb_build_array(jsonb_build_array($old$2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa$old$,$new$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','7f94a01f8a00e10902d430c0b304eb19ad65112301d0e85186021eb3038d22be','5df43de6bcc3d7fc128ecdabaab5aae8771f4cf5d456288db37dece3513f83f5',
   jsonb_build_array(jsonb_build_array($old$2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa$old$,$new$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$new$),
   jsonb_build_array($old$c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728$old$,$new$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00','5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9',
   jsonb_build_array(jsonb_build_array($old$c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728$old$,$new$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$new$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','c1ff39c6c77f268cce300351b6bfd0f9c317da360583e6b64e92767d0504090d','176f495a0e942b896ff31bd4e23743b0c70c4c994a67ee93084ca23b05f3ebdf',
   jsonb_build_array(jsonb_build_array($old$db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00$old$,$new$5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9$new$)))
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'first registration Grant predecessor differs: %',fn USING ERRCODE='55000';
  END IF;
  replacement:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(replacement)-octet_length(replace(replacement,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous first registration Grant edit: %',fn USING ERRCODE='55000';
   END IF;
   replacement:=replace(replacement,needle,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration Grant replacement differs: %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(replacement));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
   IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'installed first registration Grant body differs: %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
  OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration Grant migration changed the signed storage graph' USING ERRCODE='55000';
 END IF;
END;
$registry$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;original text;replacement text;definition text;marker text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration Grant migration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','176f495a0e942b896ff31bd4e23743b0c70c4c994a67ee93084ca23b05f3ebdf','c1ff39c6c77f268cce300351b6bfd0f9c317da360583e6b64e92767d0504090d',
   jsonb_build_array(jsonb_build_array($old$5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9$old$,$new$db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9','db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00',
   jsonb_build_array(jsonb_build_array($old$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$old$,$new$c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','5df43de6bcc3d7fc128ecdabaab5aae8771f4cf5d456288db37dece3513f83f5','7f94a01f8a00e10902d430c0b304eb19ad65112301d0e85186021eb3038d22be',
   jsonb_build_array(jsonb_build_array($old$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$old$,$new$c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728$new$),
   jsonb_build_array($old$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$old$,$new$2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa$new$))),
  ('_authority_full_contract_storage_v3()','f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b','c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728',
   jsonb_build_array(jsonb_build_array($old$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$old$,$new$2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa$new$))),
  ('_authority_crud_storage_v3()','f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a','2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa',
   jsonb_build_array(jsonb_build_array($old$ac387f8aac2b0f5380289c785f5db38f3f5f36d0d6bc1d017b41b655b457a4d3$old$,$new$08ef309a12ad2b3ef195b7bf1dfd8c39c9bae34add43ab7248251d5b845d2549$new$),
   jsonb_build_array($old$4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d$old$,$new$4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32$new$),
   jsonb_build_array($old$83e17aa04292b13f4c7dfe8eb11474b2c2149730ef0a17f335f881b7e15ff781$old$,$new$c799efb606ebb9dba1927d62c054c53f4ae4c0062f4ccfe42a72e5586cace8ba$new$),
   jsonb_build_array($old$90fd7246795b92245d65dc96a1bff75b750bbd07eea2d8c771ecbab4bbf14998$old$,$new$eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8$new$),
   jsonb_build_array($old$55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5$old$,$new$be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091$new$),
   jsonb_build_array($old$0cf6ef50b5458dfc81863a1a44162c46813399037d11a407940daba80783b4ac$old$,$new$ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3$new$),
   jsonb_build_array($old$997397170ca4e4139ab566a46d9204388714544454c23d1827ed37ef9ee9e12b$old$,$new$f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826$new$),
   jsonb_build_array($old$0a3b270a147c11b155fba003b2453baacbcf605f60601e85607879460864a3e4$old$,$new$7e46ffab30397b9836b2535d8da7de4c08706fc6605f518ac2ef5a4458112037$new$),
   jsonb_build_array($old$71ce5b502cb941ca16e69d5e2571f1334699eb71be8118445e6dfc3631c7c22d$old$,$new$d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f$new$),
   jsonb_build_array($old$2124b46aa6180daceb6cd88a8e113044c2e38cbc3200a57dfde4e2ea85fd009b$old$,$new$0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f$new$),
   jsonb_build_array($old$122acc7165f45fb094efefa63fdd9536f5232efea456eb0acd8fd8c4fd438b7b$old$,$new$099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e$new$),
   jsonb_build_array($old$63f1a8f5529ef56d60c336786fda3a0da227bdf65740b53ac40fb34b3712896d$old$,$new$277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281$new$))),
  ('_authority_resource_first_registration_surface_v1(oid)','ac387f8aac2b0f5380289c785f5db38f3f5f36d0d6bc1d017b41b655b457a4d3','08ef309a12ad2b3ef195b7bf1dfd8c39c9bae34add43ab7248251d5b845d2549',
   jsonb_build_array(jsonb_build_array($old$2124b46aa6180daceb6cd88a8e113044c2e38cbc3200a57dfde4e2ea85fd009b$old$,$new$0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f$new$),
   jsonb_build_array($old$122acc7165f45fb094efefa63fdd9536f5232efea456eb0acd8fd8c4fd438b7b$old$,$new$099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e$new$),
   jsonb_build_array($old$63f1a8f5529ef56d60c336786fda3a0da227bdf65740b53ac40fb34b3712896d$old$,$new$277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281$new$))),
  ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)','4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d','4be824f0caebd5c427edfcd159f59e39f367ff3c8ef0c1dd057056bf51adcd32',
   jsonb_build_array(jsonb_build_array($old$ IF current_result.predicate_protections IS DISTINCT FROM predicates->'protections' THEN
  RAISE EXCEPTION 'registration current predicate maximum changed' USING ERRCODE='P1034';END IF;
 -- Use the closed direct program and exact source reread. A first FULL
 -- project mirror insert must go through the enrolled first-registration
 -- certificate, including when the protected map is empty. An equal or stale
 -- program with no registration effect keeps its existing replay behavior.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels') THEN
  RAISE EXCEPTION 'initial resource registration requires an enrolled Grant decision'
   USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_grant_required';
 END IF;
 SELECT * INTO STRICT authority_result$old$,$new$ IF current_result.predicate_protections IS DISTINCT FROM predicates->'protections' THEN
  RAISE EXCEPTION 'registration current predicate maximum changed' USING ERRCODE='P1034';END IF;
 SELECT * INTO STRICT authority_result$new$))),
  ('_authority_resource_first_registration_mirror_origin_v1()','83e17aa04292b13f4c7dfe8eb11474b2c2149730ef0a17f335f881b7e15ff781','c799efb606ebb9dba1927d62c054c53f4ae4c0062f4ccfe42a72e5586cace8ba',
   jsonb_build_array(jsonb_build_array($old$OR kaname.access_labels_valid_v1(frame.cert->'initial_access_labels') IS DISTINCT FROM true$old$,$new$OR kaname.access_labels_valid_v1(frame.cert->'initial_access_labels') IS DISTINCT FROM true OR frame.cert->'initial_access_labels'='{}'::jsonb$new$))),
  ('_authority_resource_registration_direct_program_v2(jsonb,jsonb,timestamptz)','90fd7246795b92245d65dc96a1bff75b750bbd07eea2d8c771ecbab4bbf14998','eed63f8450f21d628b2772c940376d5f488e8b7b794c8ebde354169f3900bfa8',
   jsonb_build_array(jsonb_build_array($old$   OR mirror_result->'applied'$old$,$new$   OR p_certificate->'initial_access_labels'='{}'::jsonb
   OR mirror_result->'applied'$new$))),
  ('_authority_resource_registration_intent_certificate_v2(jsonb,jsonb,jsonb,jsonb)','55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5','be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091',
   jsonb_build_array(jsonb_build_array($old$   OR (intent->'InitialAccessLabels'='{}'::jsonb AND
       NOT (p_envelope ?& ARRAY['initial_issuer_population','initial_source_holds']))
   OR scope_result->'old_scopes'$old$,$new$   OR intent->'InitialAccessLabels'='{}'::jsonb
   OR scope_result->'old_scopes'$new$),
   jsonb_build_array($old$ -- A present protected-label object marks the enrolled first-registration
 -- program. An empty protected map still requires a held Grant census.$old$,$new$ -- Метки относятся к намерению и каноническому NEW. Программа физической
 -- записи остаётся прежней до реализации Apply и Grant.$new$))),
  ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','0cf6ef50b5458dfc81863a1a44162c46813399037d11a407940daba80783b4ac','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',
   jsonb_build_array(jsonb_build_array($old$jsonb_array_length(requirements)>64$old$,$new$jsonb_array_length(requirements) NOT BETWEEN 1 AND 64$new$),
   jsonb_build_array($old$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true$old$,$new$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true OR labels='{}'::jsonb$new$))),
  ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','997397170ca4e4139ab566a46d9204388714544454c23d1827ed37ef9ee9e12b','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826',
   jsonb_build_array(jsonb_build_array($old$ IF label_count=0 THEN
  sources:=jsonb_build_object('actor',jsonb_build_object('type','service_account','id',actor),
   'sources','{}'::jsonb,'source_count',0,'rows',0,'reads',0);
 ELSE
  sources:=kaname._authority_resource_access_label_sources_hold_v1('service_account',actor,requirements,
   p_rows-named_rows-used_rows,p_reads-named_reads-used_reads);
 END IF;$old$,$new$ sources:=kaname._authority_resource_access_label_sources_hold_v1('service_account',actor,requirements,
  p_rows-named_rows-used_rows,p_reads-named_reads-used_reads);$new$),
   jsonb_build_array($old$ -- Keep the common absence/named census. Definition and Apply source
 -- waits are needed only for concrete protected keys.
 SELECT count(*)::integer INTO label_count FROM jsonb_object_keys(labels);
 IF label_count>0 THEN
  PERFORM kaname._authority_role_move_copy_registry_hold_v1();
 END IF;$old$,$new$ -- Учтены одна строка manifest, две строки каталога таблиц, одна запись receipt.
 -- SHARE защищает отсутствие перекрывающегося определения и поколения значений.
 PERFORM kaname._authority_role_move_copy_registry_hold_v1();
 SELECT count(*)::integer INTO label_count FROM jsonb_object_keys(labels);$new$),
   jsonb_build_array($old$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true$old$,$new$OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true OR labels='{}'::jsonb$new$))),
  ('_authority_resource_first_registration_relation_hold_v1(jsonb,integer,integer)','0a3b270a147c11b155fba003b2453baacbcf605f60601e85607879460864a3e4','7e46ffab30397b9836b2535d8da7de4c08706fc6605f518ac2ef5a4458112037',
   jsonb_build_array(jsonb_build_array($old$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object'$old$,$new$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object' OR cert->'initial_access_labels'='{}'::jsonb$new$))),
  ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','71ce5b502cb941ca16e69d5e2571f1334699eb71be8118445e6dfc3631c7c22d','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',
   jsonb_build_array(jsonb_build_array($old$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object'$old$,$new$OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object' OR cert->'initial_access_labels'='{}'::jsonb$new$))),
  ('authority_resource_first_registration_issuer_v1(jsonb,jsonb,text[],jsonb,integer,integer)','2124b46aa6180daceb6cd88a8e113044c2e38cbc3200a57dfde4e2ea85fd009b','0902c6a39647047282608e354728fc39da3e016e750f7a694450e8b325ae631f',
   jsonb_build_array(jsonb_build_array($old$OR jsonb_typeof(c->'initial_access_labels') IS DISTINCT FROM 'object'$old$,$new$OR jsonb_typeof(c->'initial_access_labels') IS DISTINCT FROM 'object' OR c->'initial_access_labels'='{}'::jsonb$new$),
   jsonb_build_array($old$   AND m0.registration_certificate->'initial_access_labels'=m0.intent->'InitialAccessLabels'$old$,$new$   AND m0.registration_certificate->'initial_access_labels'<>'{}'::jsonb
   AND m0.registration_certificate->'initial_access_labels'=m0.intent->'InitialAccessLabels'$new$))),
  ('authority_resource_first_registration_clock_v1(jsonb,integer,integer)','122acc7165f45fb094efefa63fdd9536f5232efea456eb0acd8fd8c4fd438b7b','099cdfe25af3671c9c1dc21c43e9b10d9416701b26608149ecfa4467fb5ff73e',
   jsonb_build_array(jsonb_build_array($old$  OR kaname.access_labels_valid_v1(p_intent->'InitialAccessLabels') IS DISTINCT FROM true THEN$old$,$new$  OR kaname.access_labels_valid_v1(p_intent->'InitialAccessLabels') IS DISTINCT FROM true
  OR p_intent->'InitialAccessLabels'='{}'::jsonb THEN$new$))),
  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','63f1a8f5529ef56d60c336786fda3a0da227bdf65740b53ac40fb34b3712896d','277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281',
   jsonb_build_array(jsonb_build_array($old$first registration executor requires canonical NEW and all source holds$old$,$new$first registration executor requires protected NEW and all source holds$new$),
   jsonb_build_array($old$  OR jsonb_typeof(p_envelope->'initial_issuer_population')$old$,$new$  OR intent->'InitialAccessLabels'='{}'::jsonb
  OR jsonb_typeof(p_envelope->'initial_issuer_population')$new$)))
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'first registration Grant predecessor differs: %',fn USING ERRCODE='55000';
  END IF;
  replacement:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(replacement)-octet_length(replace(replacement,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous first registration Grant edit: %',fn USING ERRCODE='55000';
   END IF;
   replacement:=replace(replacement,needle,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration Grant replacement differs: %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(replacement));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
   IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'installed first registration Grant body differs: %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
  OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration Grant migration changed the signed storage graph' USING ERRCODE='55000';
 END IF;
END;
$registry$;
-- +goose StatementEnd
