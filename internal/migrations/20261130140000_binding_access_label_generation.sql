-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Reconciliation of protected label generations for account-scoped binding objects.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE kaname.authority_access_label_dirty_root,kaname.authority_access_label_dirty_fact IN ACCESS EXCLUSIVE MODE;
ALTER TABLE kaname.authority_access_label_dirty_root DROP CONSTRAINT authority_access_label_dirty_root_type;
ALTER TABLE kaname.authority_access_label_dirty_root ADD CONSTRAINT authority_access_label_dirty_root_type
 CHECK (root_type='iam.group' OR root_type='iam.user' OR root_type='iam.accessBinding' OR kaname._authority_access_label_dirty_root_type_valid_v1(root_type));

-- +goose StatementBegin
DO $binding_generation$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_access_label_object_generation_capture_v1(text,text,integer,integer)','a42326162a99ba566ed1992209a43f81a9a464566f7aeffcc8716a293f1fdfac','5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91',
            jsonb_build_array(jsonb_build_array($old$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user' END;$old$,$new$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user'
  WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;$new$),
            jsonb_build_array($old$'cluster','iam_role','iam_access_binding'$old$,$new$'cluster','iam_role'$new$))),
        ('authority_resource_reconcile_pending_v1(text,text,integer,integer)','83fdf25fd602ba09852eed3c74fd831128fa397cdcdb57a7b6c0d499ee1b750e','b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111',
            jsonb_build_array(jsonb_build_array($old$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user' END;$old$,$new$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user'
  WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;$new$),
            jsonb_build_array($old$'cluster','iam_role','iam_access_binding'$old$,$new$'cluster','iam_role'$new$))),
        ('_authority_access_label_generation_root_keys_v1(jsonb)','5b804b346bd94653d71ebc517e486413d3f4798cb05f7e7d0b48e84c3469e405','d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92',
            jsonb_build_array(jsonb_build_array($old$typ IS DISTINCT FROM 'iam.user' AND$old$,$new$typ IS DISTINCT FROM 'iam.user' AND typ IS DISTINCT FROM 'iam.accessBinding' AND$new$))),
        ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','a8a42b0fd7fdf88d5b0ad25e8dadee68bdaa8a10c238ed1f6fdb6dd69b830af5','8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc',
            jsonb_build_array(jsonb_build_array($old$dotted IS DISTINCT FROM 'iam.user' AND$old$,$new$dotted IS DISTINCT FROM 'iam.user' AND dotted IS DISTINCT FROM 'iam.accessBinding' AND$new$),
            jsonb_build_array($old$CASE WHEN dotted='iam.group' THEN ARRAY[30]$old$,$new$CASE WHEN dotted IN ('iam.group','iam.accessBinding') THEN ARRAY[30]$new$),
            jsonb_build_array($old$ IF dotted='iam.group' AND ($old$,$new$ IF dotted='iam.accessBinding' AND (
  model IS DISTINCT FROM 'iam_access_binding' OR coalesce(identifier,'') COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'accessBinding'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb
  OR p_lifecycle->'projects' IS DISTINCT FROM '{}'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native account-scoped root' USING ERRCODE='42501';END IF;
 IF dotted='iam.group' AND ($new$),
            jsonb_build_array($old$ IF dotted='iam.group' THEN
  source_key:=$old$,$new$ IF dotted='iam.accessBinding' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  raw:=p_lifecycle->'predicates'->source_key->0->2;
  IF raw->>'resource_type' IS DISTINCT FROM 'account' OR raw->>'scope' IS DISTINCT FROM '2'
   OR coalesce(raw->>'resource_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR p_lifecycle->'accounts' IS DISTINCT FROM jsonb_build_object(coalesce(raw->>'resource_id',''),true)
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'binding generation held account or labels differ' USING ERRCODE='42501';END IF;
  RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
 END IF;
 IF dotted='iam.group' THEN
  source_key:=$new$))),
        ('_authority_access_label_generation_discharge_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer)','6f72d3bd3eb0489280a1e3cd3aa5d323ca5ac73a051b63b7b7e7b9822c16c3e4','9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd',
            jsonb_build_array(jsonb_build_array($old$(root_row->>'root_type') IS DISTINCT FROM 'iam.user' AND$old$,$new$(root_row->>'root_type') IS DISTINCT FROM 'iam.user' AND (root_row->>'root_type') IS DISTINCT FROM 'iam.accessBinding' AND$new$))),
        ('_authority_access_label_object_generation_finish_v1(jsonb,jsonb,integer,integer)','10c43e01d6e1b930ee4c574e47007ca7154b797ee0c3ede41f520c210ecf7b1b','ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1',
            jsonb_build_array(jsonb_build_array($old$v_root_type IS DISTINCT FROM 'iam.user' AND$old$,$new$v_root_type IS DISTINCT FROM 'iam.user' AND v_root_type IS DISTINCT FROM 'iam.accessBinding' AND$new$))),
        ('_authority_access_label_generation_binding_read_hold_v1(jsonb,jsonb,jsonb,integer,integer,integer)','6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab','0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec',
            jsonb_build_array(jsonb_build_array($old$'iam.serviceAccount','iam.group','iam.user')$old$,$new$'iam.serviceAccount','iam.group','iam.user','iam.accessBinding')$new$))),
        ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','a39f5eb4c8c90be01955199ef980d50061ae05b39c9f0f9a17a5b26bc8e67bb6','f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0',
            jsonb_build_array(jsonb_build_array($old$WHEN dotted='iam.user' THEN model IS DISTINCT FROM 'iam_user'$old$,$new$WHEN dotted='iam.user' THEN model IS DISTINCT FROM 'iam_user'
    WHEN dotted='iam.accessBinding' THEN model IS DISTINCT FROM 'iam_access_binding'$new$),
            jsonb_build_array($old$entry.dotted NOT IN ('iam.group','iam.user')$old$,$new$entry.dotted NOT IN ('iam.group','iam.user','iam.accessBinding')$new$))),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','fa231c46554f5512731ad0dd2e082a3cadae5f3c4df3b58d8e4d742e3a55af9c','f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7',
            jsonb_build_array(jsonb_build_array($old$CASE WHEN dotted='iam.group' THEN ARRAY[30]$old$,$new$CASE WHEN dotted IN ('iam.group','iam.accessBinding') THEN ARRAY[30]$new$),
            jsonb_build_array($old$DECLARE checked_user_sources boolean:=false;checked_group_sources boolean:=false;$old$,$new$DECLARE checked_user_sources boolean:=false;checked_group_sources boolean:=false;checked_binding_sources boolean:=false;$new$),
            jsonb_build_array($old$  IF dotted='iam.group' AND NOT checked_group_sources THEN$old$,$new$  IF dotted='iam.accessBinding' AND NOT checked_binding_sources THEN
   used_rows:=used_rows+3;used_reads:=used_reads+1;checked_binding_sources:=true;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'binding generation source shape exceeds budget' USING ERRCODE='54000';END IF;
   IF (SELECT count(*) FROM pg_catalog.pg_class c
     WHERE c.oid IN ('kaname.access_bindings'::regclass,'kaname.accounts'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT c.relhasrules AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>3 THEN
    RAISE EXCEPTION 'binding generation requires ordinary native sources' USING ERRCODE='42501';END IF;
  END IF;
  IF dotted='iam.group' AND NOT checked_group_sources THEN$new$),
            jsonb_build_array($old$    IF dotted='iam.group' AND (kind NOT IN (23,30)$old$,$new$    IF dotted='iam.accessBinding' AND (kind NOT IN (23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 23 THEN 'kaname.accounts'::regclass ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN
     RAISE EXCEPTION 'binding generation native held relation differs' USING ERRCODE='42501';END IF;
    IF dotted='iam.group' AND (kind NOT IN (23,30)$new$))),
        ('_authority_access_label_generation_lifecycle_finish_v1(jsonb,jsonb,integer,integer)','6f629cf14fffaaea6dc5d76f2a584d42ca0225bc2e4e4321fba0dfdba6feb151','033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302',
            jsonb_build_array(jsonb_build_array($old$CASE dotted WHEN 'iam.user' THEN 'users' ELSE 'groups' END;$old$,$new$CASE dotted WHEN 'iam.user' THEN 'users' WHEN 'iam.accessBinding' THEN 'access_bindings' ELSE 'groups' END;$new$))),
        ('_authority_access_label_freshness_storage_v1()','2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b','13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc',
            jsonb_build_array(jsonb_build_array($old$root_type=''iam.user''::textORkaname._authority_access_label_dirty_root_type_valid_v1root_type$old$,$new$root_type=''iam.user''::textORroot_type=''iam.accessBinding''::textORkaname._authority_access_label_dirty_root_type_valid_v1root_type$new$))),
        ('_authority_crud_storage_v3()','bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f','5d245310c2443f5cc8e081984f209305699dc8877825bab64434792122c94212',
         $cascade_edits$[
 [
  "a42326162a99ba566ed1992209a43f81a9a464566f7aeffcc8716a293f1fdfac",
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91"
 ],
 [
  "5b804b346bd94653d71ebc517e486413d3f4798cb05f7e7d0b48e84c3469e405",
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92"
 ],
 [
  "a8a42b0fd7fdf88d5b0ad25e8dadee68bdaa8a10c238ed1f6fdb6dd69b830af5",
  "8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc"
 ],
 [
  "6f72d3bd3eb0489280a1e3cd3aa5d323ca5ac73a051b63b7b7e7b9822c16c3e4",
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd"
 ],
 [
  "10c43e01d6e1b930ee4c574e47007ca7154b797ee0c3ede41f520c210ecf7b1b",
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1"
 ],
 [
  "6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab",
  "0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec"
 ],
 [
  "a39f5eb4c8c90be01955199ef980d50061ae05b39c9f0f9a17a5b26bc8e67bb6",
  "f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0"
 ],
 [
  "fa231c46554f5512731ad0dd2e082a3cadae5f3c4df3b58d8e4d742e3a55af9c",
  "f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7"
 ],
 [
  "6f629cf14fffaaea6dc5d76f2a584d42ca0225bc2e4e4321fba0dfdba6feb151",
  "033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334','d182f036f3b1075a14dee7b8b01d1a2f10a5024b64e12b340c0979e1adab40c9',
         $cascade_edits$[
 [
  "2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b",
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc"
 ],
 [
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f",
  "5d245310c2443f5cc8e081984f209305699dc8877825bab64434792122c94212"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','2a05c5afa8d2c4e2d07ba7f8f52f22e3b4915cbeb5c30325ff62a46e1349b229','b339595fcee5ff6cb0ae390f07e9b133dab3931462f62f2ad3771884b432d3de',
         $cascade_edits$[
 [
  "a42326162a99ba566ed1992209a43f81a9a464566f7aeffcc8716a293f1fdfac",
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91"
 ],
 [
  "83fdf25fd602ba09852eed3c74fd831128fa397cdcdb57a7b6c0d499ee1b750e",
  "b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111"
 ],
 [
  "5b804b346bd94653d71ebc517e486413d3f4798cb05f7e7d0b48e84c3469e405",
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92"
 ],
 [
  "6f72d3bd3eb0489280a1e3cd3aa5d323ca5ac73a051b63b7b7e7b9822c16c3e4",
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd"
 ],
 [
  "10c43e01d6e1b930ee4c574e47007ca7154b797ee0c3ede41f520c210ecf7b1b",
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1"
 ],
 [
  "2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b",
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc"
 ],
 [
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f",
  "5d245310c2443f5cc8e081984f209305699dc8877825bab64434792122c94212"
 ],
 [
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334",
  "d182f036f3b1075a14dee7b8b01d1a2f10a5024b64e12b340c0979e1adab40c9"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f','b9a41acbed0b1f2b67cf37ee991c27a7b0b7c6b0e1bd234238cfa4f948d40c5d',
         $cascade_edits$[
 [
  "2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b",
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc"
 ],
 [
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334",
  "d182f036f3b1075a14dee7b8b01d1a2f10a5024b64e12b340c0979e1adab40c9"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','366869b5752834bb410b96673f0567ba0f1eda828bef704475b164a57e55c184','e6e6d54e3496e4e6bcee4eb4f27d0766e929105a0325fa810d900ce991239992',
         $cascade_edits$[
 [
  "f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f",
  "b9a41acbed0b1f2b67cf37ee991c27a7b0b7c6b0e1bd234238cfa4f948d40c5d"
 ]
]$cascade_edits$::jsonb)
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding generation predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding generation edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding generation installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding generation installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_access_label_freshness_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding generation storage differs' USING ERRCODE='55000';
    END IF;
END;
$binding_generation$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE kaname.authority_access_label_dirty_root,kaname.authority_access_label_dirty_fact IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $down$
BEGIN
 IF EXISTS (SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.accessBinding') THEN
  RAISE EXCEPTION 'binding access label generations must be drained before rollback' USING ERRCODE='55000';END IF;
END;
$down$;
-- +goose StatementEnd
ALTER TABLE kaname.authority_access_label_dirty_root DROP CONSTRAINT authority_access_label_dirty_root_type;
ALTER TABLE kaname.authority_access_label_dirty_root ADD CONSTRAINT authority_access_label_dirty_root_type
 CHECK (root_type='iam.group' OR root_type='iam.user' OR kaname._authority_access_label_dirty_root_type_valid_v1(root_type));

-- +goose StatementBegin
DO $binding_generation$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e6e6d54e3496e4e6bcee4eb4f27d0766e929105a0325fa810d900ce991239992','366869b5752834bb410b96673f0567ba0f1eda828bef704475b164a57e55c184',
         $cascade_edits$[
 [
  "b9a41acbed0b1f2b67cf37ee991c27a7b0b7c6b0e1bd234238cfa4f948d40c5d",
  "f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','b9a41acbed0b1f2b67cf37ee991c27a7b0b7c6b0e1bd234238cfa4f948d40c5d','f8c1550719b003f049d0c679ea2a16f70e2ddcbcdd8b552db6c2a61b23c6a24f',
         $cascade_edits$[
 [
  "d182f036f3b1075a14dee7b8b01d1a2f10a5024b64e12b340c0979e1adab40c9",
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334"
 ],
 [
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc",
  "2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','b339595fcee5ff6cb0ae390f07e9b133dab3931462f62f2ad3771884b432d3de','2a05c5afa8d2c4e2d07ba7f8f52f22e3b4915cbeb5c30325ff62a46e1349b229',
         $cascade_edits$[
 [
  "d182f036f3b1075a14dee7b8b01d1a2f10a5024b64e12b340c0979e1adab40c9",
  "96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334"
 ],
 [
  "5d245310c2443f5cc8e081984f209305699dc8877825bab64434792122c94212",
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f"
 ],
 [
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc",
  "2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b"
 ],
 [
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1",
  "10c43e01d6e1b930ee4c574e47007ca7154b797ee0c3ede41f520c210ecf7b1b"
 ],
 [
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd",
  "6f72d3bd3eb0489280a1e3cd3aa5d323ca5ac73a051b63b7b7e7b9822c16c3e4"
 ],
 [
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92",
  "5b804b346bd94653d71ebc517e486413d3f4798cb05f7e7d0b48e84c3469e405"
 ],
 [
  "b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111",
  "83fdf25fd602ba09852eed3c74fd831128fa397cdcdb57a7b6c0d499ee1b750e"
 ],
 [
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91",
  "a42326162a99ba566ed1992209a43f81a9a464566f7aeffcc8716a293f1fdfac"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','d182f036f3b1075a14dee7b8b01d1a2f10a5024b64e12b340c0979e1adab40c9','96db0e45e0f87a8af5ade9c23d117bc724ff5a519e2bc03104a67a22ff0bc334',
         $cascade_edits$[
 [
  "5d245310c2443f5cc8e081984f209305699dc8877825bab64434792122c94212",
  "bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f"
 ],
 [
  "13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc",
  "2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','5d245310c2443f5cc8e081984f209305699dc8877825bab64434792122c94212','bbf775fc72732a91547133b9453021382c9baee74b8d59235100049abb5eb95f',
         $cascade_edits$[
 [
  "033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302",
  "6f629cf14fffaaea6dc5d76f2a584d42ca0225bc2e4e4321fba0dfdba6feb151"
 ],
 [
  "f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7",
  "fa231c46554f5512731ad0dd2e082a3cadae5f3c4df3b58d8e4d742e3a55af9c"
 ],
 [
  "f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0",
  "a39f5eb4c8c90be01955199ef980d50061ae05b39c9f0f9a17a5b26bc8e67bb6"
 ],
 [
  "0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec",
  "6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab"
 ],
 [
  "ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1",
  "10c43e01d6e1b930ee4c574e47007ca7154b797ee0c3ede41f520c210ecf7b1b"
 ],
 [
  "9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd",
  "6f72d3bd3eb0489280a1e3cd3aa5d323ca5ac73a051b63b7b7e7b9822c16c3e4"
 ],
 [
  "8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc",
  "a8a42b0fd7fdf88d5b0ad25e8dadee68bdaa8a10c238ed1f6fdb6dd69b830af5"
 ],
 [
  "d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92",
  "5b804b346bd94653d71ebc517e486413d3f4798cb05f7e7d0b48e84c3469e405"
 ],
 [
  "5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91",
  "a42326162a99ba566ed1992209a43f81a9a464566f7aeffcc8716a293f1fdfac"
 ]
]$cascade_edits$::jsonb),
        ('_authority_access_label_freshness_storage_v1()','13c938370694db32daf039ab53cf725bd1e4396ae1cc4d346ddc4621517ac4dc','2ae2a6ff97608b798e664995ac982845de380d936cee83815eaa0eb86569227b',
            jsonb_build_array(jsonb_build_array($old$root_type=''iam.user''::textORroot_type=''iam.accessBinding''::textORkaname._authority_access_label_dirty_root_type_valid_v1root_type$old$,$new$root_type=''iam.user''::textORkaname._authority_access_label_dirty_root_type_valid_v1root_type$new$))),
        ('_authority_access_label_generation_lifecycle_finish_v1(jsonb,jsonb,integer,integer)','033651ed58cbe291e7e3422df34b63383e473f1bbf0a5ee88a13c3a0288dc302','6f629cf14fffaaea6dc5d76f2a584d42ca0225bc2e4e4321fba0dfdba6feb151',
            jsonb_build_array(jsonb_build_array($old$CASE dotted WHEN 'iam.user' THEN 'users' WHEN 'iam.accessBinding' THEN 'access_bindings' ELSE 'groups' END;$old$,$new$CASE dotted WHEN 'iam.user' THEN 'users' ELSE 'groups' END;$new$))),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','f0b6b8f0a1a0ebb6d4972b393c9ae4663ee833243c6e2d5f9efd02093c4f71d7','fa231c46554f5512731ad0dd2e082a3cadae5f3c4df3b58d8e4d742e3a55af9c',
            jsonb_build_array(jsonb_build_array($old$    IF dotted='iam.accessBinding' AND (kind NOT IN (23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 23 THEN 'kaname.accounts'::regclass ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN
     RAISE EXCEPTION 'binding generation native held relation differs' USING ERRCODE='42501';END IF;
    IF dotted='iam.group' AND (kind NOT IN (23,30)$old$,$new$    IF dotted='iam.group' AND (kind NOT IN (23,30)$new$),
            jsonb_build_array($old$  IF dotted='iam.accessBinding' AND NOT checked_binding_sources THEN
   used_rows:=used_rows+3;used_reads:=used_reads+1;checked_binding_sources:=true;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'binding generation source shape exceeds budget' USING ERRCODE='54000';END IF;
   IF (SELECT count(*) FROM pg_catalog.pg_class c
     WHERE c.oid IN ('kaname.access_bindings'::regclass,'kaname.accounts'::regclass,'kaname.catalog_resource'::regclass)
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT c.relhasrules AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid))<>3 THEN
    RAISE EXCEPTION 'binding generation requires ordinary native sources' USING ERRCODE='42501';END IF;
  END IF;
  IF dotted='iam.group' AND NOT checked_group_sources THEN$old$,$new$  IF dotted='iam.group' AND NOT checked_group_sources THEN$new$),
            jsonb_build_array($old$DECLARE checked_user_sources boolean:=false;checked_group_sources boolean:=false;checked_binding_sources boolean:=false;$old$,$new$DECLARE checked_user_sources boolean:=false;checked_group_sources boolean:=false;$new$),
            jsonb_build_array($old$CASE WHEN dotted IN ('iam.group','iam.accessBinding') THEN ARRAY[30]$old$,$new$CASE WHEN dotted='iam.group' THEN ARRAY[30]$new$))),
        ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','f79823f15fbddcbee2fceda24866507abab4d70c357eedffe8030689607f49b0','a39f5eb4c8c90be01955199ef980d50061ae05b39c9f0f9a17a5b26bc8e67bb6',
            jsonb_build_array(jsonb_build_array($old$entry.dotted NOT IN ('iam.group','iam.user','iam.accessBinding')$old$,$new$entry.dotted NOT IN ('iam.group','iam.user')$new$),
            jsonb_build_array($old$WHEN dotted='iam.user' THEN model IS DISTINCT FROM 'iam_user'
    WHEN dotted='iam.accessBinding' THEN model IS DISTINCT FROM 'iam_access_binding'$old$,$new$WHEN dotted='iam.user' THEN model IS DISTINCT FROM 'iam_user'$new$))),
        ('_authority_access_label_generation_binding_read_hold_v1(jsonb,jsonb,jsonb,integer,integer,integer)','0ec72993e48866b7ea741a575403d95efd1000b0d8f95884ea1350479ad3c1ec','6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab',
            jsonb_build_array(jsonb_build_array($old$'iam.serviceAccount','iam.group','iam.user','iam.accessBinding')$old$,$new$'iam.serviceAccount','iam.group','iam.user')$new$))),
        ('_authority_access_label_object_generation_finish_v1(jsonb,jsonb,integer,integer)','ba84a79bcea9b091bdec7d5c6eead89df912dbf0a5d958fb499ab896366ffad1','10c43e01d6e1b930ee4c574e47007ca7154b797ee0c3ede41f520c210ecf7b1b',
            jsonb_build_array(jsonb_build_array($old$v_root_type IS DISTINCT FROM 'iam.user' AND v_root_type IS DISTINCT FROM 'iam.accessBinding' AND$old$,$new$v_root_type IS DISTINCT FROM 'iam.user' AND$new$))),
        ('_authority_access_label_generation_discharge_v1(jsonb,jsonb,jsonb,jsonb,timestamptz,integer)','9f9b837a542bc63dbf4828b2019ff00069b0eeed560b8aaa93a1b6a9a9f20dfd','6f72d3bd3eb0489280a1e3cd3aa5d323ca5ac73a051b63b7b7e7b9822c16c3e4',
            jsonb_build_array(jsonb_build_array($old$(root_row->>'root_type') IS DISTINCT FROM 'iam.user' AND (root_row->>'root_type') IS DISTINCT FROM 'iam.accessBinding' AND$old$,$new$(root_row->>'root_type') IS DISTINCT FROM 'iam.user' AND$new$))),
        ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','8c25e97725598d6a177bff04a7e0def9618e35ec435f1f8973a23cb8b291e7fc','a8a42b0fd7fdf88d5b0ad25e8dadee68bdaa8a10c238ed1f6fdb6dd69b830af5',
            jsonb_build_array(jsonb_build_array($old$ IF dotted='iam.accessBinding' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  raw:=p_lifecycle->'predicates'->source_key->0->2;
  IF raw->>'resource_type' IS DISTINCT FROM 'account' OR raw->>'scope' IS DISTINCT FROM '2'
   OR coalesce(raw->>'resource_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR p_lifecycle->'accounts' IS DISTINCT FROM jsonb_build_object(coalesce(raw->>'resource_id',''),true)
   OR raw->'access_labels' IS DISTINCT FROM p_root_state#>'{2,new_labels}'
   OR kaname.access_labels_valid_v1(raw->'access_labels') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'binding generation held account or labels differ' USING ERRCODE='42501';END IF;
  RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
 END IF;
 IF dotted='iam.group' THEN
  source_key:=$old$,$new$ IF dotted='iam.group' THEN
  source_key:=$new$),
            jsonb_build_array($old$ IF dotted='iam.accessBinding' AND (
  model IS DISTINCT FROM 'iam_access_binding' OR coalesce(identifier,'') COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'accessBinding'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb
  OR p_lifecycle->'projects' IS DISTINCT FROM '{}'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native account-scoped root' USING ERRCODE='42501';END IF;
 IF dotted='iam.group' AND ($old$,$new$ IF dotted='iam.group' AND ($new$),
            jsonb_build_array($old$CASE WHEN dotted IN ('iam.group','iam.accessBinding') THEN ARRAY[30]$old$,$new$CASE WHEN dotted='iam.group' THEN ARRAY[30]$new$),
            jsonb_build_array($old$dotted IS DISTINCT FROM 'iam.user' AND dotted IS DISTINCT FROM 'iam.accessBinding' AND$old$,$new$dotted IS DISTINCT FROM 'iam.user' AND$new$))),
        ('_authority_access_label_generation_root_keys_v1(jsonb)','d00ce91282bf957d64a823b77816add595d6672fdb817d6f2685e2cfc6292d92','5b804b346bd94653d71ebc517e486413d3f4798cb05f7e7d0b48e84c3469e405',
            jsonb_build_array(jsonb_build_array($old$typ IS DISTINCT FROM 'iam.user' AND typ IS DISTINCT FROM 'iam.accessBinding' AND$old$,$new$typ IS DISTINCT FROM 'iam.user' AND$new$))),
        ('authority_resource_reconcile_pending_v1(text,text,integer,integer)','b06e729ef117188f7696c192b05f544c561f95c91043408e79e94d4d3401c111','83fdf25fd602ba09852eed3c74fd831128fa397cdcdb57a7b6c0d499ee1b750e',
            jsonb_build_array(jsonb_build_array($old$'cluster','iam_role'$old$,$new$'cluster','iam_role','iam_access_binding'$new$),
            jsonb_build_array($old$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user'
  WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;$old$,$new$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user' END;$new$))),
        ('_authority_access_label_object_generation_capture_v1(text,text,integer,integer)','5a4e9031de01679dabfe9d17953d90dce60ecb97fd063b221bae904aac703b91','a42326162a99ba566ed1992209a43f81a9a464566f7aeffcc8716a293f1fdfac',
            jsonb_build_array(jsonb_build_array($old$'cluster','iam_role'$old$,$new$'cluster','iam_role','iam_access_binding'$new$),
            jsonb_build_array($old$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user'
  WHEN 'iam_access_binding' THEN 'iam.accessBinding' END;$old$,$new$WHEN 'iam_group' THEN 'iam.group' WHEN 'iam_user' THEN 'iam.user' END;$new$)))
    ) AS edits(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding generation predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding generation edit ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding generation installed body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding generation installed catalog differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_access_label_freshness_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding generation storage differs' USING ERRCODE='55000';
    END IF;
END;
$binding_generation$;
-- +goose StatementEnd
