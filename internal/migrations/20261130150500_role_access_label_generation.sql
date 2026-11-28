-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Give protected Role generations a native lifecycle, including a globally
-- fenced proof of a role that was deleted before its queued reconciliation.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE kaname.authority_access_label_dirty_root,kaname.authority_access_label_dirty_fact IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $predecessor$
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
END;
$predecessor$;
-- +goose StatementEnd

ALTER TABLE kaname.authority_access_label_dirty_root DROP CONSTRAINT authority_access_label_dirty_root_type;
ALTER TABLE kaname.authority_access_label_dirty_root ADD CONSTRAINT authority_access_label_dirty_root_type CHECK (root_type='iam.group' OR root_type='iam.user' OR root_type='iam.accessBinding' OR root_type='iam.role' OR kaname._authority_access_label_dirty_root_type_valid_v1(root_type));

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_access_label_object_generation_capture_v1(text,text,integer,integer)','5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91','f43c5b33e7fda4234416f44b4961f83fded1709146ef822b826a187818b70bfe',$edits$[
 [
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;",
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' WHEN 'iam_role' THEN 'iam.role' END;"
 ],
 [
  "p_model NOT IN ('cluster','iam_role')",
  "p_model<>'cluster'"
 ]
]$edits$::jsonb),
        ('authority_resource_reconcile_pending_v1(text,text,integer,integer)','b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111','5bef184abadbb4c7b0d1ff51f60d03dbc1a1235f675e48fa3fcc7f31c6ac7bdc',$edits$[
 [
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;",
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' WHEN 'iam_role' THEN 'iam.role' END;"
 ],
 [
  "p_model NOT IN ('cluster','iam_role')",
  "p_model<>'cluster'"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_root_keys_v1(jsonb)','d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92','a5d184c5061f58670f729f631add644bc173dc753b9e63882b03e5bf95330a56',$edits$[
 [
  "typ IS DISTINCT FROM 'iam.accessBinding' AND",
  "typ IS DISTINCT FROM 'iam.accessBinding' AND typ IS DISTINCT FROM 'iam.role' AND"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_discharge_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer)','9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd','bd4649a411c045f405bbf50eeee1f067ae61853f66b55cf6aa83a6a5b445778a',$edits$[
 [
  "(root_row->>'root_type') IS DISTINCT FROM 'iam.accessBinding' AND",
  "(root_row->>'root_type') IS DISTINCT FROM 'iam.accessBinding' AND (root_row->>'root_type') IS DISTINCT FROM 'iam.role' AND"
 ]
]$edits$::jsonb),
        ('_authority_access_label_object_generation_finish_v1(jsonb,jsonb,integer,integer)','ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1','9c07a2617a58207b957adc68d4ba2649d517572044790cc70b743901f439b68a',$edits$[
 [
  "v_root_type IS DISTINCT FROM 'iam.accessBinding' AND",
  "v_root_type IS DISTINCT FROM 'iam.accessBinding' AND v_root_type IS DISTINCT FROM 'iam.role' AND"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_binding_read_hold_v1(jsonb,jsonb,jsonb,integer,integer,integer)','0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec','3c3ee9799b8a396c37bedc7bee2065a8bf3f1feb7be5fd34b5e14298197bbe5e',$edits$[
 [
  "'iam.group','iam.user','iam.accessBinding') THEN CONTINUE",
  "'iam.group','iam.user','iam.accessBinding','iam.role') THEN CONTINUE"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0','f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070',jsonb_build_array(
jsonb_build_array($previous$WHEN dotted='iam.accessBinding' THEN model IS DISTINCT FROM 'iam_access_binding'$previous$,$changed$WHEN dotted='iam.accessBinding' THEN model IS DISTINCT FROM 'iam_access_binding'
    WHEN dotted='iam.role' THEN model IS DISTINCT FROM 'iam_role'$changed$),
jsonb_build_array($previous$entry.dotted NOT IN ('iam.group','iam.user','iam.accessBinding')$previous$,$changed$entry.dotted NOT IN ('iam.group','iam.user','iam.accessBinding','iam.role')$changed$),
jsonb_build_array($previous$  IF (p_certificate->'graphs') ? entry.key THEN$previous$,$changed$  IF entry.lifecycle AND entry.dotted='iam.role' THEN
   lifecycle_source:=kaname._authority_resource_require_capture_v2(p_index,30,entry.dotted,entry.id);
   work:=work+1;
   IF jsonb_array_length(lifecycle_source->'states')=0 THEN
    -- Deletion leaves the persisted generation and its complete fact census.
    -- Without a live Role scope the worker must use a global fence.
    p_certificate:=jsonb_set(p_certificate,'{global}','true'::jsonb);
   END IF;
  END IF;
  IF (p_certificate->'graphs') ? entry.key THEN$changed$)
)),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc','55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15',jsonb_build_array(
jsonb_build_array($previous$checked_binding_sources boolean:=false;root jsonb;$previous$,$changed$checked_binding_sources boolean:=false;checked_role_sources boolean:=false;root jsonb;$changed$),
jsonb_build_array($previous$dotted IN ('iam.group','iam.accessBinding')$previous$,$changed$dotted IN ('iam.group','iam.accessBinding','iam.role')$changed$),
jsonb_build_array($previous$  IF dotted='iam.group' AND NOT checked_group_sources THEN$previous$,$changed$  IF dotted='iam.role' AND NOT checked_role_sources THEN
   used_rows:=used_rows+4;used_reads:=used_reads+1;checked_role_sources:=true;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'role generation source shape exceeds budget' USING ERRCODE='54000';END IF;
   IF (SELECT count(*) FROM pg_catalog.pg_class c
     WHERE c.oid IN ('kaname.roles'::regclass,'kaname.accounts'::regclass,'kaname.projects'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity
          OR c.relhasrules OR c.relispartition OR c.relhassubclass)
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>4 THEN
    RAISE EXCEPTION 'role generation requires ordinary native sources' USING ERRCODE='42501';END IF;
  END IF;
  IF dotted='iam.role' AND graph->'present'='false'::jsonb THEN
   used_rows:=used_rows+1;used_reads:=used_reads+1;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'absent role generation hold exceeds budget' USING ERRCODE='54000';END IF;
   IF kaname.authority_protocol_attestation()->>'mode' IS DISTINCT FROM 'global' THEN
    RAISE EXCEPTION 'absent role generation requires global custody' USING ERRCODE='42501';END IF;
   BEGIN
    LOCK TABLE ONLY kaname.roles IN SHARE MODE NOWAIT;
    IF EXISTS(SELECT FROM ONLY kaname.roles WHERE id=identifier) THEN
     RAISE EXCEPTION 'role reappeared before generation hold' USING ERRCODE='40001';END IF;
   EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'role generation source is busy' USING ERRCODE='40001';
   END;
  END IF;
  IF dotted='iam.group' AND NOT checked_group_sources THEN$changed$),
jsonb_build_array($previous$    IF dotted='iam.group' AND (kind NOT IN (23,30)$previous$,$changed$    IF dotted='iam.role' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>CASE WHEN kind=30 AND graph->'present'='false'::jsonb THEN 0 ELSE 1 END
     OR EXISTS(SELECT FROM jsonb_array_elements(p_current->entry.key) v WHERE v->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.roles'::regclass END)::oid::text)) THEN
     RAISE EXCEPTION 'role generation native held relation differs' USING ERRCODE='42501';END IF;
    IF dotted='iam.group' AND (kind NOT IN (23,30)$changed$)
)),
        ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2','75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713',jsonb_build_array(
jsonb_build_array($previous$binding_account text;binding_project text;binding_anchor text;$previous$,$changed$binding_account text;binding_project text;binding_anchor text;role_account text;role_project text;$changed$),
jsonb_build_array($previous$dotted IS DISTINCT FROM 'iam.accessBinding' AND$previous$,$changed$dotted IS DISTINCT FROM 'iam.accessBinding' AND dotted IS DISTINCT FROM 'iam.role' AND$changed$),
jsonb_build_array($previous$dotted IN ('iam.group','iam.accessBinding')$previous$,$changed$dotted IN ('iam.group','iam.accessBinding','iam.role')$changed$),
jsonb_build_array($previous$ IF dotted='iam.group' AND ($previous$,$changed$ IF dotted='iam.role' AND (model IS DISTINCT FROM 'iam_role' OR coalesce(identifier,'') COLLATE "C" !~ '^rol[a-zA-Z0-9_-]{1,61}$'
  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'role'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'role generation requires the native Role catalog' USING ERRCODE='42501';END IF;
 IF dotted='iam.group' AND ($changed$),
jsonb_build_array($previous$  IF kind IN (23,30) AND jsonb_array_length(entry.value)<>1 THEN$previous$,$changed$  IF kind IN (23,30) AND jsonb_array_length(entry.value)<>(CASE
     WHEN kind=30 AND dotted='iam.role' AND p_lifecycle->'present'='false'::jsonb THEN 0 ELSE 1 END) THEN$changed$),
jsonb_build_array($previous$ IF dotted='iam.group' THEN
  source_key:=$previous$,$changed$ IF dotted='iam.role' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  IF p_lifecycle->'present'='false'::jsonb THEN
   IF p_lifecycle->'accounts'<>'{}'::jsonb OR p_lifecycle->'projects'<>'{}'::jsonb THEN
    RAISE EXCEPTION 'absent role generation has a live scope' USING ERRCODE='42501';END IF;
   RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
  END IF;
  raw:=p_lifecycle->'predicates'->source_key->0->2;
  role_account:=nullif(raw->>'account_id','');role_project:=nullif(raw->>'project_id','');
  IF raw->'is_system' IS DISTINCT FROM 'false'::jsonb OR raw->>'cluster_id' IS NOT NULL
   OR raw->>'owner_module' IS NOT NULL OR (role_account IS NULL)=(role_project IS NULL)
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'role generation held row or labels differ' USING ERRCODE='42501';END IF;
  IF role_project IS NOT NULL THEN
   source_key:=jsonb_build_array(1,'project',role_project,'')::text;
   role_account:=p_lifecycle#>>ARRAY['predicates',source_key,'0','2','account_id'];
   IF role_project COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$' THEN
    RAISE EXCEPTION 'role generation project differs' USING ERRCODE='42501';END IF;
  END IF;
  IF coalesce(role_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR p_lifecycle->'accounts' IS DISTINCT FROM jsonb_build_object(coalesce(role_account,''),true)
   OR p_lifecycle->'projects' IS DISTINCT FROM (CASE WHEN role_project IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(role_project,true) END) THEN
   RAISE EXCEPTION 'role generation physical ancestry differs' USING ERRCODE='42501';END IF;
  RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
 END IF;
 IF dotted='iam.group' THEN
  source_key:=$changed$)
)),
        ('_authority_access_label_generation_lifecycle_finish_v1(jsonb,jsonb,integer,integer)','033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302','463aba837612beaf9969fc9bb0fbb15752c72704a7bc1b5d920a18d66f772808',$edits$[
 [
  "WHEN 'iam.accessBinding' THEN 'access_bindings' ELSE 'groups' END",
  "WHEN 'iam.accessBinding' THEN 'access_bindings' WHEN 'iam.role' THEN 'roles' ELSE 'groups' END"
 ]
]$edits$::jsonb),
        ('_authority_access_label_freshness_storage_v1()','13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc','a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d',$edits$[
 [
  "root_type=''iam.accessBinding''::textORkaname.",
  "root_type=''iam.accessBinding''::textORroot_type=''iam.role''::textORkaname."
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','0bb663c66a7c241a7a59bc959679ba3fd7540a86cbeeb720db7dd9d2cb561ca0','df78b485a4ec20b658131a4ab66ac591bd5ea03b97a820cb4b19e11657b10558',$edits$[
 [
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91",
  "f43c5b33e7fda4234416f44b4961f83fded1709146ef822b826a187818b70bfe"
 ],
 [
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92",
  "a5d184c5061f58670f729f631add644bc173dc753b9e63882b03e5bf95330a56"
 ],
 [
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd",
  "bd4649a411c045f405bbf50eeee1f067ae61853f66b55cf6aa83a6a5b445778a"
 ],
 [
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1",
  "9c07a2617a58207b957adc68d4ba2649d517572044790cc70b743901f439b68a"
 ],
 [
  "0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec",
  "3c3ee9799b8a396c37bedc7bee2065a8bf3f1feb7be5fd34b5e14298197bbe5e"
 ],
 [
  "f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0",
  "f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070"
 ],
 [
  "cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc",
  "55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15"
 ],
 [
  "38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2",
  "75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713"
 ],
 [
  "033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302",
  "463aba837612beaf9969fc9bb0fbb15752c72704a7bc1b5d920a18d66f772808"
 ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','3d72cfdc21acb750b261e5adbcb6e6f547196b7b9027685e6fa5f4e970ceea5f','348d3a09cd4b8ccfe7d9de85c2465806f68734080dbbd055b853c24b099a238a',$edits$[
 [
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc",
  "a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d"
 ],
 [
  "0bb663c66a7c241a7a59bc959679ba3fd7540a86cbeeb720db7dd9d2cb561ca0",
  "df78b485a4ec20b658131a4ab66ac591bd5ea03b97a820cb4b19e11657b10558"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','83e2a73f1726d30f19caca8713bfbcd917e511cfa94fded0ececd5dcc004d84f','888278327db79ba1f5bdd44ee9abaaaae29ffe74df77605d05fb47ba4f4de75a',$edits$[
 [
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc",
  "a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d"
 ],
 [
  "3d72cfdc21acb750b261e5adbcb6e6f547196b7b9027685e6fa5f4e970ceea5f",
  "348d3a09cd4b8ccfe7d9de85c2465806f68734080dbbd055b853c24b099a238a"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','fa313ff667689cc090eab3561583c8a97b70f76e2857784c0e97b041113a8734','22ac4d38ac626357ba876c05c047638793efd94071fd1971209d275d9346c90c',$edits$[
 [
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91",
  "f43c5b33e7fda4234416f44b4961f83fded1709146ef822b826a187818b70bfe"
 ],
 [
  "b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111",
  "5bef184abadbb4c7b0d1ff51f60d03dbc1a1235f675e48fa3fcc7f31c6ac7bdc"
 ],
 [
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92",
  "a5d184c5061f58670f729f631add644bc173dc753b9e63882b03e5bf95330a56"
 ],
 [
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd",
  "bd4649a411c045f405bbf50eeee1f067ae61853f66b55cf6aa83a6a5b445778a"
 ],
 [
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1",
  "9c07a2617a58207b957adc68d4ba2649d517572044790cc70b743901f439b68a"
 ],
 [
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc",
  "a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d"
 ],
 [
  "0bb663c66a7c241a7a59bc959679ba3fd7540a86cbeeb720db7dd9d2cb561ca0",
  "df78b485a4ec20b658131a4ab66ac591bd5ea03b97a820cb4b19e11657b10558"
 ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','215849b72be38a7890422a49d20b0ec5816ed3f55e752d77d9a8013123d077e7','a23735af51322ee3dc1468b43075f9a3044a9e16fac293c396f087458141bdef',$edits$[
 [
  "83e2a73f1726d30f19caca8713bfbcd917e511cfa94fded0ececd5dcc004d84f",
  "888278327db79ba1f5bdd44ee9abaaaae29ffe74df77605d05fb47ba4f4de75a"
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
LOCK TABLE kaname.authority_access_label_dirty_root,kaname.authority_access_label_dirty_fact IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $predecessor$
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role') THEN
        RAISE EXCEPTION 'complete pending role generations before rollback' USING ERRCODE='55000';
    END IF;
END;
$predecessor$;
-- +goose StatementEnd

ALTER TABLE kaname.authority_access_label_dirty_root DROP CONSTRAINT authority_access_label_dirty_root_type;
ALTER TABLE kaname.authority_access_label_dirty_root ADD CONSTRAINT authority_access_label_dirty_root_type CHECK (root_type='iam.group' OR root_type='iam.user' OR root_type='iam.accessBinding' OR kaname._authority_access_label_dirty_root_type_valid_v1(root_type));

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','a23735af51322ee3dc1468b43075f9a3044a9e16fac293c396f087458141bdef','215849b72be38a7890422a49d20b0ec5816ed3f55e752d77d9a8013123d077e7',$edits$[
 [
  "888278327db79ba1f5bdd44ee9abaaaae29ffe74df77605d05fb47ba4f4de75a",
  "83e2a73f1726d30f19caca8713bfbcd917e511cfa94fded0ececd5dcc004d84f"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','22ac4d38ac626357ba876c05c047638793efd94071fd1971209d275d9346c90c','fa313ff667689cc090eab3561583c8a97b70f76e2857784c0e97b041113a8734',$edits$[
 [
  "df78b485a4ec20b658131a4ab66ac591bd5ea03b97a820cb4b19e11657b10558",
  "0bb663c66a7c241a7a59bc959679ba3fd7540a86cbeeb720db7dd9d2cb561ca0"
 ],
 [
  "a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d",
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc"
 ],
 [
  "9c07a2617a58207b957adc68d4ba2649d517572044790cc70b743901f439b68a",
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1"
 ],
 [
  "bd4649a411c045f405bbf50eeee1f067ae61853f66b55cf6aa83a6a5b445778a",
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd"
 ],
 [
  "a5d184c5061f58670f729f631add644bc173dc753b9e63882b03e5bf95330a56",
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92"
 ],
 [
  "5bef184abadbb4c7b0d1ff51f60d03dbc1a1235f675e48fa3fcc7f31c6ac7bdc",
  "b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111"
 ],
 [
  "f43c5b33e7fda4234416f44b4961f83fded1709146ef822b826a187818b70bfe",
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','888278327db79ba1f5bdd44ee9abaaaae29ffe74df77605d05fb47ba4f4de75a','83e2a73f1726d30f19caca8713bfbcd917e511cfa94fded0ececd5dcc004d84f',$edits$[
 [
  "348d3a09cd4b8ccfe7d9de85c2465806f68734080dbbd055b853c24b099a238a",
  "3d72cfdc21acb750b261e5adbcb6e6f547196b7b9027685e6fa5f4e970ceea5f"
 ],
 [
  "a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d",
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc"
 ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','348d3a09cd4b8ccfe7d9de85c2465806f68734080dbbd055b853c24b099a238a','3d72cfdc21acb750b261e5adbcb6e6f547196b7b9027685e6fa5f4e970ceea5f',$edits$[
 [
  "df78b485a4ec20b658131a4ab66ac591bd5ea03b97a820cb4b19e11657b10558",
  "0bb663c66a7c241a7a59bc959679ba3fd7540a86cbeeb720db7dd9d2cb561ca0"
 ],
 [
  "a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d",
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc"
 ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','df78b485a4ec20b658131a4ab66ac591bd5ea03b97a820cb4b19e11657b10558','0bb663c66a7c241a7a59bc959679ba3fd7540a86cbeeb720db7dd9d2cb561ca0',$edits$[
 [
  "463aba837612beaf9969fc9bb0fbb15752c72704a7bc1b5d920a18d66f772808",
  "033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302"
 ],
 [
  "75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713",
  "38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2"
 ],
 [
  "55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15",
  "cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc"
 ],
 [
  "f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070",
  "f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0"
 ],
 [
  "3c3ee9799b8a396c37bedc7bee2065a8bf3f1feb7be5fd34b5e14298197bbe5e",
  "0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec"
 ],
 [
  "9c07a2617a58207b957adc68d4ba2649d517572044790cc70b743901f439b68a",
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1"
 ],
 [
  "bd4649a411c045f405bbf50eeee1f067ae61853f66b55cf6aa83a6a5b445778a",
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd"
 ],
 [
  "a5d184c5061f58670f729f631add644bc173dc753b9e63882b03e5bf95330a56",
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92"
 ],
 [
  "f43c5b33e7fda4234416f44b4961f83fded1709146ef822b826a187818b70bfe",
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91"
 ]
]$edits$::jsonb),
        ('_authority_access_label_freshness_storage_v1()','a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d','13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc',$edits$[
 [
  "root_type=''iam.accessBinding''::textORroot_type=''iam.role''::textORkaname.",
  "root_type=''iam.accessBinding''::textORkaname."
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_lifecycle_finish_v1(jsonb,jsonb,integer,integer)','463aba837612beaf9969fc9bb0fbb15752c72704a7bc1b5d920a18d66f772808','033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302',$edits$[
 [
  "WHEN 'iam.accessBinding' THEN 'access_bindings' WHEN 'iam.role' THEN 'roles' ELSE 'groups' END",
  "WHEN 'iam.accessBinding' THEN 'access_bindings' ELSE 'groups' END"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713','38bea45114848117fb709f598e197d396ab298d821e811f60052273ec00effa2',jsonb_build_array(
jsonb_build_array($previous$ IF dotted='iam.role' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  IF p_lifecycle->'present'='false'::jsonb THEN
   IF p_lifecycle->'accounts'<>'{}'::jsonb OR p_lifecycle->'projects'<>'{}'::jsonb THEN
    RAISE EXCEPTION 'absent role generation has a live scope' USING ERRCODE='42501';END IF;
   RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
  END IF;
  raw:=p_lifecycle->'predicates'->source_key->0->2;
  role_account:=nullif(raw->>'account_id','');role_project:=nullif(raw->>'project_id','');
  IF raw->'is_system' IS DISTINCT FROM 'false'::jsonb OR raw->>'cluster_id' IS NOT NULL
   OR raw->>'owner_module' IS NOT NULL OR (role_account IS NULL)=(role_project IS NULL)
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'role generation held row or labels differ' USING ERRCODE='42501';END IF;
  IF role_project IS NOT NULL THEN
   source_key:=jsonb_build_array(1,'project',role_project,'')::text;
   role_account:=p_lifecycle#>>ARRAY['predicates',source_key,'0','2','account_id'];
   IF role_project COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$' THEN
    RAISE EXCEPTION 'role generation project differs' USING ERRCODE='42501';END IF;
  END IF;
  IF coalesce(role_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR p_lifecycle->'accounts' IS DISTINCT FROM jsonb_build_object(coalesce(role_account,''),true)
   OR p_lifecycle->'projects' IS DISTINCT FROM (CASE WHEN role_project IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(role_project,true) END) THEN
   RAISE EXCEPTION 'role generation physical ancestry differs' USING ERRCODE='42501';END IF;
  RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
 END IF;
 IF dotted='iam.group' THEN
  source_key:=$previous$,$changed$ IF dotted='iam.group' THEN
  source_key:=$changed$),
jsonb_build_array($previous$  IF kind IN (23,30) AND jsonb_array_length(entry.value)<>(CASE
     WHEN kind=30 AND dotted='iam.role' AND p_lifecycle->'present'='false'::jsonb THEN 0 ELSE 1 END) THEN$previous$,$changed$  IF kind IN (23,30) AND jsonb_array_length(entry.value)<>1 THEN$changed$),
jsonb_build_array($previous$ IF dotted='iam.role' AND (model IS DISTINCT FROM 'iam_role' OR coalesce(identifier,'') COLLATE "C" !~ '^rol[a-zA-Z0-9_-]{1,61}$'
  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'role'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'role generation requires the native Role catalog' USING ERRCODE='42501';END IF;
 IF dotted='iam.group' AND ($previous$,$changed$ IF dotted='iam.group' AND ($changed$),
jsonb_build_array($previous$dotted IN ('iam.group','iam.accessBinding','iam.role')$previous$,$changed$dotted IN ('iam.group','iam.accessBinding')$changed$),
jsonb_build_array($previous$dotted IS DISTINCT FROM 'iam.accessBinding' AND dotted IS DISTINCT FROM 'iam.role' AND$previous$,$changed$dotted IS DISTINCT FROM 'iam.accessBinding' AND$changed$),
jsonb_build_array($previous$binding_account text;binding_project text;binding_anchor text;role_account text;role_project text;$previous$,$changed$binding_account text;binding_project text;binding_anchor text;$changed$)
)),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15','cb1ac2c8eb31de5faa82f8e9277e4a95ed65d0c1f3c94abd4db48ded208268cc',jsonb_build_array(
jsonb_build_array($previous$    IF dotted='iam.role' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>CASE WHEN kind=30 AND graph->'present'='false'::jsonb THEN 0 ELSE 1 END
     OR EXISTS(SELECT FROM jsonb_array_elements(p_current->entry.key) v WHERE v->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.roles'::regclass END)::oid::text)) THEN
     RAISE EXCEPTION 'role generation native held relation differs' USING ERRCODE='42501';END IF;
    IF dotted='iam.group' AND (kind NOT IN (23,30)$previous$,$changed$    IF dotted='iam.group' AND (kind NOT IN (23,30)$changed$),
jsonb_build_array($previous$  IF dotted='iam.role' AND NOT checked_role_sources THEN
   used_rows:=used_rows+4;used_reads:=used_reads+1;checked_role_sources:=true;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'role generation source shape exceeds budget' USING ERRCODE='54000';END IF;
   IF (SELECT count(*) FROM pg_catalog.pg_class c
     WHERE c.oid IN ('kaname.roles'::regclass,'kaname.accounts'::regclass,'kaname.projects'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity
          OR c.relhasrules OR c.relispartition OR c.relhassubclass)
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>4 THEN
    RAISE EXCEPTION 'role generation requires ordinary native sources' USING ERRCODE='42501';END IF;
  END IF;
  IF dotted='iam.role' AND graph->'present'='false'::jsonb THEN
   used_rows:=used_rows+1;used_reads:=used_reads+1;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'absent role generation hold exceeds budget' USING ERRCODE='54000';END IF;
   IF kaname.authority_protocol_attestation()->>'mode' IS DISTINCT FROM 'global' THEN
    RAISE EXCEPTION 'absent role generation requires global custody' USING ERRCODE='42501';END IF;
   BEGIN
    LOCK TABLE ONLY kaname.roles IN SHARE MODE NOWAIT;
    IF EXISTS(SELECT FROM ONLY kaname.roles WHERE id=identifier) THEN
     RAISE EXCEPTION 'role reappeared before generation hold' USING ERRCODE='40001';END IF;
   EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'role generation source is busy' USING ERRCODE='40001';
   END;
  END IF;
  IF dotted='iam.group' AND NOT checked_group_sources THEN$previous$,$changed$  IF dotted='iam.group' AND NOT checked_group_sources THEN$changed$),
jsonb_build_array($previous$dotted IN ('iam.group','iam.accessBinding','iam.role')$previous$,$changed$dotted IN ('iam.group','iam.accessBinding')$changed$),
jsonb_build_array($previous$checked_binding_sources boolean:=false;checked_role_sources boolean:=false;root jsonb;$previous$,$changed$checked_binding_sources boolean:=false;root jsonb;$changed$)
)),
        ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','f055ebcf75a9547532f9352a9a4e819c7e612d125cc3260c607709d4fc08b070','f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0',jsonb_build_array(
jsonb_build_array($previous$  IF entry.lifecycle AND entry.dotted='iam.role' THEN
   lifecycle_source:=kaname._authority_resource_require_capture_v2(p_index,30,entry.dotted,entry.id);
   work:=work+1;
   IF jsonb_array_length(lifecycle_source->'states')=0 THEN
    -- Deletion leaves the persisted generation and its complete fact census.
    -- Without a live Role scope the worker must use a global fence.
    p_certificate:=jsonb_set(p_certificate,'{global}','true'::jsonb);
   END IF;
  END IF;
  IF (p_certificate->'graphs') ? entry.key THEN$previous$,$changed$  IF (p_certificate->'graphs') ? entry.key THEN$changed$),
jsonb_build_array($previous$entry.dotted NOT IN ('iam.group','iam.user','iam.accessBinding','iam.role')$previous$,$changed$entry.dotted NOT IN ('iam.group','iam.user','iam.accessBinding')$changed$),
jsonb_build_array($previous$WHEN dotted='iam.accessBinding' THEN model IS DISTINCT FROM 'iam_access_binding'
    WHEN dotted='iam.role' THEN model IS DISTINCT FROM 'iam_role'$previous$,$changed$WHEN dotted='iam.accessBinding' THEN model IS DISTINCT FROM 'iam_access_binding'$changed$)
)),
        ('_authority_access_label_generation_binding_read_hold_v1(jsonb,jsonb,jsonb,integer,integer,integer)','3c3ee9799b8a396c37bedc7bee2065a8bf3f1feb7be5fd34b5e14298197bbe5e','0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec',$edits$[
 [
  "'iam.group','iam.user','iam.accessBinding','iam.role') THEN CONTINUE",
  "'iam.group','iam.user','iam.accessBinding') THEN CONTINUE"
 ]
]$edits$::jsonb),
        ('_authority_access_label_object_generation_finish_v1(jsonb,jsonb,integer,integer)','9c07a2617a58207b957adc68d4ba2649d517572044790cc70b743901f439b68a','ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1',$edits$[
 [
  "v_root_type IS DISTINCT FROM 'iam.accessBinding' AND v_root_type IS DISTINCT FROM 'iam.role' AND",
  "v_root_type IS DISTINCT FROM 'iam.accessBinding' AND"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_discharge_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer)','bd4649a411c045f405bbf50eeee1f067ae61853f66b55cf6aa83a6a5b445778a','9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd',$edits$[
 [
  "(root_row->>'root_type') IS DISTINCT FROM 'iam.accessBinding' AND (root_row->>'root_type') IS DISTINCT FROM 'iam.role' AND",
  "(root_row->>'root_type') IS DISTINCT FROM 'iam.accessBinding' AND"
 ]
]$edits$::jsonb),
        ('_authority_access_label_generation_root_keys_v1(jsonb)','a5d184c5061f58670f729f631add644bc173dc753b9e63882b03e5bf95330a56','d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92',$edits$[
 [
  "typ IS DISTINCT FROM 'iam.accessBinding' AND typ IS DISTINCT FROM 'iam.role' AND",
  "typ IS DISTINCT FROM 'iam.accessBinding' AND"
 ]
]$edits$::jsonb),
        ('authority_resource_reconcile_pending_v1(text,text,integer,integer)','5bef184abadbb4c7b0d1ff51f60d03dbc1a1235f675e48fa3fcc7f31c6ac7bdc','b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111',$edits$[
 [
  "p_model<>'cluster'",
  "p_model NOT IN ('cluster','iam_role')"
 ],
 [
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' WHEN 'iam_role' THEN 'iam.role' END;",
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;"
 ]
]$edits$::jsonb),
        ('_authority_access_label_object_generation_capture_v1(text,text,integer,integer)','f43c5b33e7fda4234416f44b4961f83fded1709146ef822b826a187818b70bfe','5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91',$edits$[
 [
  "p_model<>'cluster'",
  "p_model NOT IN ('cluster','iam_role')"
 ],
 [
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' WHEN 'iam_role' THEN 'iam.role' END;",
  "WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;"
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
