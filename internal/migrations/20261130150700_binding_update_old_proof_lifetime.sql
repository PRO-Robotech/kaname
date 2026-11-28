-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_old_lifetime$
DECLARE item record; fn regprocedure; original text; definition text; body text; edit jsonb; needle text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_metadata_binding_old_plan_v1(jsonb,jsonb,text[],jsonb,integer)','832ed5fb141578f27509074e2adbbc3959ed9767435c77c69084ba3b029d7c5a','4017cdc1c766d4dcb6a428f4336c1067850d0e7e3ce8d3e5c57cfaf3ea16b7b3',jsonb_build_array(
  jsonb_build_array($edit$   graph:=p_partition->'affected'->(jsonb_build_array(member->>'object_type',member->>'object_id')::text)->'graph';
   IF graph IS NULL THEN CONTINUE; END IF;
   IF member->>'binding_id' IS DISTINCT FROM binding_id$edit$,$edit$   coordinate:=jsonb_build_array(member->>'object_type',member->>'object_id')::text;
   IF NOT (p_partition->'affected') ? coordinate THEN CONTINUE; END IF;
   graph:=p_partition->'affected'->coordinate->'graph';
   IF jsonb_typeof(graph) IS DISTINCT FROM 'object' OR member->>'binding_id' IS DISTINCT FROM binding_id$edit$))),
 ('_authority_metadata_binding_fold_old_v1(jsonb,jsonb,jsonb,jsonb,integer)','921c698c37fd17d1352793068207d8bc6760f5f5f87d1036e7952ec192e3e85b','19c8f4a054ea6441de13e3510762524452a98238120312ad6ff8d6aa2adaff57',jsonb_build_array(
  jsonb_build_array($edit$ object_key text; subject text; rel text; source jsonb; fact jsonb; fact_key text;$edit$,$edit$ object_key text; subject text; rel text; source jsonb; fact jsonb; fact_key text; member_key text;
 matched text[]:=ARRAY[]::text[];$edit$),
  jsonb_build_array($edit$ FOR carrier IN SELECT key,value FROM jsonb_each(p_verified->'bindings') LOOP
  work:=work+1;$edit$,$edit$ SELECT count(*) INTO work FROM jsonb_object_keys(p_members);
 IF work>p_work THEN
  RAISE EXCEPTION 'binding retention OLD member fold exhausted' USING ERRCODE='54000';
 END IF;
 FOR carrier IN SELECT key,value FROM jsonb_each(p_verified->'bindings') LOOP
  work:=work+1;
  IF work>p_work THEN
   RAISE EXCEPTION 'binding retention OLD member fold exhausted' USING ERRCODE='54000';
  END IF;$edit$),
  jsonb_build_array($edit$   IF member->>'Status' IS DISTINCT FROM 'ACTIVE' OR NOT p_members ? jsonb_build_array(
    carrier.key,member->>'ObjectType',member->>'ObjectID',member->>'RuleFP')::text THEN CONTINUE; END IF;$edit$,$edit$   member_key:=jsonb_build_array(carrier.key,member->>'ObjectType',member->>'ObjectID',member->>'RuleFP')::text;
   IF member->>'Status' IS DISTINCT FROM 'ACTIVE' OR NOT p_members ? member_key THEN CONTINUE; END IF;
   IF jsonb_typeof(member->'Tuples') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'binding retention OLD member tuple set missing' USING ERRCODE='42501';
   END IF;
   matched:=array_append(matched,member_key);$edit$),
  jsonb_build_array($edit$ IF (SELECT count(*) FROM jsonb_object_keys(objects))>4096 THEN$edit$,$edit$ -- A current ABSENT or REJECTED projection cannot enumerate outputs of a
 -- physically ACTIVE OLD member. An incomplete ledger cannot close that gap.
 IF EXISTS(SELECT key FROM jsonb_object_keys(p_members) key
  EXCEPT SELECT key FROM unnest(matched) key) THEN
  RAISE EXCEPTION 'binding retention OLD active member lacks canonical proof' USING ERRCODE='42501';
 END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(objects))>4096 THEN$edit$))),
 ('authority_grant_mutation_preflight(text)','8ef00bb883b777d2abf07b0f43589dbd5fad7ac01c9bae8b3f22821e549060e8','3404547ab4317e2929703d714162904b7fe63c649454671a6b5fdde3182b403d',jsonb_build_array(
  jsonb_build_array($edit$   (p_profile='binding' AND$edit$,$edit$   (p_profile IN ('binding','binding_protected_update') AND$edit$),
  jsonb_build_array($edit$ IF p_profile='delegation' THEN
  LOCK TABLE$edit$,$edit$ IF p_profile='binding_protected_update' THEN
  -- Check owner custody and the signed binding decision before taking locks.
  PERFORM kaname._authority_metadata_binding_stashed_v1();
 END IF;
 IF p_profile='delegation' THEN
  LOCK TABLE$edit$),
  jsonb_build_array($edit$  -- nextval держит RowExclusiveLock последовательности до конца TX (PG16).$edit$,$edit$ END IF;
 IF p_profile IN ('binding','withdrawal') THEN
  -- nextval держит RowExclusiveLock последовательности до конца TX (PG16).
  -- Protected Update takes these real locks after OLD proof via the binding profile.$edit$),
  jsonb_build_array($edit$ IF p_profile IN ('binding','withdrawal') THEN PERFORM kaname._authority_sequence_expect_v3('binding');END IF;$edit$,$edit$ IF p_profile IN ('binding','binding_protected_update','withdrawal') THEN
  PERFORM kaname._authority_sequence_expect_v3('binding');
 END IF;$edit$))),
 ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08','296cb9509db91f63d677d5002976ea32637025adf061b96ba95d3bba8c87dc0b',jsonb_build_array(
  jsonb_build_array($edit$            PERFORM kaname.authority_grant_mutation_preflight('binding');$edit$,$edit$            PERFORM kaname.authority_grant_mutation_preflight('binding_protected_update');$edit$),
  jsonb_build_array($edit$    WHEN 'reserve' THEN
        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;$edit$,$edit$    WHEN 'reserve' THEN$edit$))),
 ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e','b29fa2ef5b91cef72c119131d5223ca4950759cc91bf121926eb6786bfc2343d',jsonb_build_array(
  jsonb_build_array($edit$        'retention',jsonb_build_object('certificate',certificate,'sources',physical_sources,$edit$,$edit$        'retention',jsonb_build_object('certificate',certificate,'sources',physical_sources,
            'old_coverage',jsonb_build_object('uncovered',packet->'uncovered',
                'affected',packet->'affected','carriers',packet->'carriers'),$edit$))),
 ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d','94f0a898d30a071d62d8ea5d19aef93884e975600fe425e1a5e0909a42b06820',jsonb_build_array(
  jsonb_build_array($edit$ reserve_reads:=kaname._authority_sequence_reserve_v3($edit$,$edit$ -- The held OLD proof is complete before the shared preflight touches either
 -- sequence. Keep its actual sequence locks and the journal key reservations
 -- ahead of the signed final clock.
 PERFORM kaname.authority_grant_mutation_preflight('binding');
 IF proof->>'writer_contract'='1' THEN
  -- Let ordinary queue DML proceed while sequence lock acquisition waits.
  LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
 END IF;
 reserve_reads:=kaname._authority_sequence_reserve_v3($edit$))),
 ('authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)','e61671f4d1772bdd1d1b8837866ba639e3b45e42014ee7c7e844655fb5d5b281','ac6f0a6011d1133a4447146fb01a1bae34266e05b733887341d1ec744db72b11',jsonb_build_array(
  jsonb_build_array($edit$ retained jsonb;
 facts jsonb;$edit$,$edit$ retained jsonb;
 evidence jsonb;
 old_coverage jsonb;
 facts jsonb;$edit$),
  jsonb_build_array($edit$ retained:=kaname._authority_metadata_access_label_retained_select_v1($edit$,$edit$ -- The owner origin above matched this selected clock to the signed decision.
 -- An independently covered OLD fact must still have that proof at this clock
 -- before ordinary pending selection can write a generation or any effect.
 evidence:=held#>'{access_label_freshness_proofs,retention}';
 old_coverage:=evidence->'old_coverage';
 BEGIN
  used_work:=used_work+kaname._authority_metadata_binding_old_coverage_v1(
   old_coverage->'uncovered',old_coverage->'affected',old_coverage->'carriers',
   evidence->'certificate',evidence->'sources',decision,p_work-used_work);
 EXCEPTION WHEN insufficient_privilege THEN
  RAISE EXCEPTION 'binding retention OLD proof missing at signed final clock'
   USING ERRCODE='42501',CONSTRAINT='binding_retention_old_final';
 END;
 retained:=kaname._authority_metadata_access_label_retained_select_v1($edit$))),
 ('_authority_crud_storage_v3()','127682e70ae2bfc6dfbc585cf0eec0bd187e8a1812a59574f382d495af76dce0','02063b27b90f299931899ab1e16b3f13a973effbc34f8038f898f871da5fa79b',jsonb_build_array(
  jsonb_build_array($edit$832ed5fb141578f27509074e2adbbc3959ed9767435c77c69084ba3b029d7c5a$edit$,$edit$4017cdc1c766d4dcb6a428f4336c1067850d0e7e3ce8d3e5c57cfaf3ea16b7b3$edit$),
  jsonb_build_array($edit$921c698c37fd17d1352793068207d8bc6760f5f5f87d1036e7952ec192e3e85b$edit$,$edit$19c8f4a054ea6441de13e3510762524452a98238120312ad6ff8d6aa2adaff57$edit$),
  jsonb_build_array($edit$8ef00bb883b777d2abf07b0f43589dbd5fad7ac01c9bae8b3f22821e549060e8$edit$,$edit$3404547ab4317e2929703d714162904b7fe63c649454671a6b5fdde3182b403d$edit$),
  jsonb_build_array($edit$aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08$edit$,$edit$296cb9509db91f63d677d5002976ea32637025adf061b96ba95d3bba8c87dc0b$edit$),
  jsonb_build_array($edit$db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e$edit$,$edit$b29fa2ef5b91cef72c119131d5223ca4950759cc91bf121926eb6786bfc2343d$edit$),
  jsonb_build_array($edit$428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d$edit$,$edit$94f0a898d30a071d62d8ea5d19aef93884e975600fe425e1a5e0909a42b06820$edit$),
  jsonb_build_array($edit$e61671f4d1772bdd1d1b8837866ba639e3b45e42014ee7c7e844655fb5d5b281$edit$,$edit$ac6f0a6011d1133a4447146fb01a1bae34266e05b733887341d1ec744db72b11$edit$))),
 ('_authority_full_contract_storage_v3()','8d2495264d62a9e7ce30fa6e09953f5e8e985999bd8bdf74111e951f939837bc','023b637a9c668b3ee51f4834c278da1b192d75f66a5628e54b4718fedcb3cd59',jsonb_build_array(
  jsonb_build_array($edit$127682e70ae2bfc6dfbc585cf0eec0bd187e8a1812a59574f382d495af76dce0$edit$,$edit$02063b27b90f299931899ab1e16b3f13a973effbc34f8038f898f871da5fa79b$edit$))),
 ('authority_metadata_service_account_access_label_ready_v1()','7e3586bbe8c41eaedced4969e97fb685b0eb5a04a6f9b63cafd6b8c39869d1b7','a943467508bfa60471169d7856da707a3b10ba77bca90d208c47c023c3dd8de0',jsonb_build_array(
  jsonb_build_array($edit$127682e70ae2bfc6dfbc585cf0eec0bd187e8a1812a59574f382d495af76dce0$edit$,$edit$02063b27b90f299931899ab1e16b3f13a973effbc34f8038f898f871da5fa79b$edit$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','36553d5b9f1022c6757bf5f4c577bc8a13795b8640446f73f07e6465a1420632','7d70abf98eb45f041b9394c3cedbe0f650887e981ff62a6a4754195ae3f49899',jsonb_build_array(
  jsonb_build_array($edit$8d2495264d62a9e7ce30fa6e09953f5e8e985999bd8bdf74111e951f939837bc$edit$,$edit$023b637a9c668b3ee51f4834c278da1b192d75f66a5628e54b4718fedcb3cd59$edit$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','f344f49dc4f071731cb94c0b64c27afcfd8d772f331766a8d97e58aee2f438be','e3d58f8e773fe31c08a7c11eec53d62f64e466adc69ba4abb52d3bd5e23288c0',jsonb_build_array(
  jsonb_build_array($edit$36553d5b9f1022c6757bf5f4c577bc8a13795b8640446f73f07e6465a1420632$edit$,$edit$7d70abf98eb45f041b9394c3cedbe0f650887e981ff62a6a4754195ae3f49899$edit$)))
 ) AS patches(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'binding OLD lifetime predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding OLD lifetime patch differs for %',fn USING ERRCODE='55000';
   END IF;
   body:=replace(body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'binding OLD lifetime body differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,original,body);
 END LOOP;
END;
$binding_old_lifetime$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_old_lifetime$
DECLARE item record; fn regprocedure; original text; definition text; body text; edit jsonb; needle text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e3d58f8e773fe31c08a7c11eec53d62f64e466adc69ba4abb52d3bd5e23288c0','f344f49dc4f071731cb94c0b64c27afcfd8d772f331766a8d97e58aee2f438be',jsonb_build_array(
  jsonb_build_array($edit$7d70abf98eb45f041b9394c3cedbe0f650887e981ff62a6a4754195ae3f49899$edit$,$edit$36553d5b9f1022c6757bf5f4c577bc8a13795b8640446f73f07e6465a1420632$edit$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','7d70abf98eb45f041b9394c3cedbe0f650887e981ff62a6a4754195ae3f49899','36553d5b9f1022c6757bf5f4c577bc8a13795b8640446f73f07e6465a1420632',jsonb_build_array(
  jsonb_build_array($edit$023b637a9c668b3ee51f4834c278da1b192d75f66a5628e54b4718fedcb3cd59$edit$,$edit$8d2495264d62a9e7ce30fa6e09953f5e8e985999bd8bdf74111e951f939837bc$edit$))),
 ('authority_metadata_service_account_access_label_ready_v1()','a943467508bfa60471169d7856da707a3b10ba77bca90d208c47c023c3dd8de0','7e3586bbe8c41eaedced4969e97fb685b0eb5a04a6f9b63cafd6b8c39869d1b7',jsonb_build_array(
  jsonb_build_array($edit$02063b27b90f299931899ab1e16b3f13a973effbc34f8038f898f871da5fa79b$edit$,$edit$127682e70ae2bfc6dfbc585cf0eec0bd187e8a1812a59574f382d495af76dce0$edit$))),
 ('_authority_full_contract_storage_v3()','023b637a9c668b3ee51f4834c278da1b192d75f66a5628e54b4718fedcb3cd59','8d2495264d62a9e7ce30fa6e09953f5e8e985999bd8bdf74111e951f939837bc',jsonb_build_array(
  jsonb_build_array($edit$02063b27b90f299931899ab1e16b3f13a973effbc34f8038f898f871da5fa79b$edit$,$edit$127682e70ae2bfc6dfbc585cf0eec0bd187e8a1812a59574f382d495af76dce0$edit$))),
 ('_authority_crud_storage_v3()','02063b27b90f299931899ab1e16b3f13a973effbc34f8038f898f871da5fa79b','127682e70ae2bfc6dfbc585cf0eec0bd187e8a1812a59574f382d495af76dce0',jsonb_build_array(
  jsonb_build_array($edit$ac6f0a6011d1133a4447146fb01a1bae34266e05b733887341d1ec744db72b11$edit$,$edit$e61671f4d1772bdd1d1b8837866ba639e3b45e42014ee7c7e844655fb5d5b281$edit$),
  jsonb_build_array($edit$94f0a898d30a071d62d8ea5d19aef93884e975600fe425e1a5e0909a42b06820$edit$,$edit$428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d$edit$),
  jsonb_build_array($edit$b29fa2ef5b91cef72c119131d5223ca4950759cc91bf121926eb6786bfc2343d$edit$,$edit$db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e$edit$),
  jsonb_build_array($edit$296cb9509db91f63d677d5002976ea32637025adf061b96ba95d3bba8c87dc0b$edit$,$edit$aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08$edit$),
  jsonb_build_array($edit$3404547ab4317e2929703d714162904b7fe63c649454671a6b5fdde3182b403d$edit$,$edit$8ef00bb883b777d2abf07b0f43589dbd5fad7ac01c9bae8b3f22821e549060e8$edit$),
  jsonb_build_array($edit$19c8f4a054ea6441de13e3510762524452a98238120312ad6ff8d6aa2adaff57$edit$,$edit$921c698c37fd17d1352793068207d8bc6760f5f5f87d1036e7952ec192e3e85b$edit$),
  jsonb_build_array($edit$4017cdc1c766d4dcb6a428f4336c1067850d0e7e3ce8d3e5c57cfaf3ea16b7b3$edit$,$edit$832ed5fb141578f27509074e2adbbc3959ed9767435c77c69084ba3b029d7c5a$edit$))),
 ('authority_binding_update_labels_execute_v1(text,jsonb,text,text,integer,integer,integer)','ac6f0a6011d1133a4447146fb01a1bae34266e05b733887341d1ec744db72b11','e61671f4d1772bdd1d1b8837866ba639e3b45e42014ee7c7e844655fb5d5b281',jsonb_build_array(
  jsonb_build_array($edit$ -- The owner origin above matched this selected clock to the signed decision.
 -- An independently covered OLD fact must still have that proof at this clock
 -- before ordinary pending selection can write a generation or any effect.
 evidence:=held#>'{access_label_freshness_proofs,retention}';
 old_coverage:=evidence->'old_coverage';
 BEGIN
  used_work:=used_work+kaname._authority_metadata_binding_old_coverage_v1(
   old_coverage->'uncovered',old_coverage->'affected',old_coverage->'carriers',
   evidence->'certificate',evidence->'sources',decision,p_work-used_work);
 EXCEPTION WHEN insufficient_privilege THEN
  RAISE EXCEPTION 'binding retention OLD proof missing at signed final clock'
   USING ERRCODE='42501',CONSTRAINT='binding_retention_old_final';
 END;
 retained:=kaname._authority_metadata_access_label_retained_select_v1($edit$,$edit$ retained:=kaname._authority_metadata_access_label_retained_select_v1($edit$),
  jsonb_build_array($edit$ retained jsonb;
 evidence jsonb;
 old_coverage jsonb;
 facts jsonb;$edit$,$edit$ retained jsonb;
 facts jsonb;$edit$))),
 ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','94f0a898d30a071d62d8ea5d19aef93884e975600fe425e1a5e0909a42b06820','428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d',jsonb_build_array(
  jsonb_build_array($edit$ -- The held OLD proof is complete before the shared preflight touches either
 -- sequence. Keep its actual sequence locks and the journal key reservations
 -- ahead of the signed final clock.
 PERFORM kaname.authority_grant_mutation_preflight('binding');
 IF proof->>'writer_contract'='1' THEN
  -- Let ordinary queue DML proceed while sequence lock acquisition waits.
  LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
 END IF;
 reserve_reads:=kaname._authority_sequence_reserve_v3($edit$,$edit$ reserve_reads:=kaname._authority_sequence_reserve_v3($edit$))),
 ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','b29fa2ef5b91cef72c119131d5223ca4950759cc91bf121926eb6786bfc2343d','db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e',jsonb_build_array(
  jsonb_build_array($edit$        'retention',jsonb_build_object('certificate',certificate,'sources',physical_sources,
            'old_coverage',jsonb_build_object('uncovered',packet->'uncovered',
                'affected',packet->'affected','carriers',packet->'carriers'),$edit$,$edit$        'retention',jsonb_build_object('certificate',certificate,'sources',physical_sources,$edit$))),
 ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','296cb9509db91f63d677d5002976ea32637025adf061b96ba95d3bba8c87dc0b','aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08',jsonb_build_array(
  jsonb_build_array($edit$    WHEN 'reserve' THEN$edit$,$edit$    WHEN 'reserve' THEN
        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;$edit$),
  jsonb_build_array($edit$            PERFORM kaname.authority_grant_mutation_preflight('binding_protected_update');$edit$,$edit$            PERFORM kaname.authority_grant_mutation_preflight('binding');$edit$))),
 ('authority_grant_mutation_preflight(text)','3404547ab4317e2929703d714162904b7fe63c649454671a6b5fdde3182b403d','8ef00bb883b777d2abf07b0f43589dbd5fad7ac01c9bae8b3f22821e549060e8',jsonb_build_array(
  jsonb_build_array($edit$ IF p_profile IN ('binding','binding_protected_update','withdrawal') THEN
  PERFORM kaname._authority_sequence_expect_v3('binding');
 END IF;$edit$,$edit$ IF p_profile IN ('binding','withdrawal') THEN PERFORM kaname._authority_sequence_expect_v3('binding');END IF;$edit$),
  jsonb_build_array($edit$ END IF;
 IF p_profile IN ('binding','withdrawal') THEN
  -- nextval держит RowExclusiveLock последовательности до конца TX (PG16).
  -- Protected Update takes these real locks after OLD proof via the binding profile.$edit$,$edit$  -- nextval держит RowExclusiveLock последовательности до конца TX (PG16).$edit$),
  jsonb_build_array($edit$ IF p_profile='binding_protected_update' THEN
  -- Check owner custody and the signed binding decision before taking locks.
  PERFORM kaname._authority_metadata_binding_stashed_v1();
 END IF;
 IF p_profile='delegation' THEN
  LOCK TABLE$edit$,$edit$ IF p_profile='delegation' THEN
  LOCK TABLE$edit$),
  jsonb_build_array($edit$   (p_profile IN ('binding','binding_protected_update') AND$edit$,$edit$   (p_profile='binding' AND$edit$))),
 ('_authority_metadata_binding_fold_old_v1(jsonb,jsonb,jsonb,jsonb,integer)','19c8f4a054ea6441de13e3510762524452a98238120312ad6ff8d6aa2adaff57','921c698c37fd17d1352793068207d8bc6760f5f5f87d1036e7952ec192e3e85b',jsonb_build_array(
  jsonb_build_array($edit$ -- A current ABSENT or REJECTED projection cannot enumerate outputs of a
 -- physically ACTIVE OLD member. An incomplete ledger cannot close that gap.
 IF EXISTS(SELECT key FROM jsonb_object_keys(p_members) key
  EXCEPT SELECT key FROM unnest(matched) key) THEN
  RAISE EXCEPTION 'binding retention OLD active member lacks canonical proof' USING ERRCODE='42501';
 END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(objects))>4096 THEN$edit$,$edit$ IF (SELECT count(*) FROM jsonb_object_keys(objects))>4096 THEN$edit$),
  jsonb_build_array($edit$   member_key:=jsonb_build_array(carrier.key,member->>'ObjectType',member->>'ObjectID',member->>'RuleFP')::text;
   IF member->>'Status' IS DISTINCT FROM 'ACTIVE' OR NOT p_members ? member_key THEN CONTINUE; END IF;
   IF jsonb_typeof(member->'Tuples') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'binding retention OLD member tuple set missing' USING ERRCODE='42501';
   END IF;
   matched:=array_append(matched,member_key);$edit$,$edit$   IF member->>'Status' IS DISTINCT FROM 'ACTIVE' OR NOT p_members ? jsonb_build_array(
    carrier.key,member->>'ObjectType',member->>'ObjectID',member->>'RuleFP')::text THEN CONTINUE; END IF;$edit$),
  jsonb_build_array($edit$ SELECT count(*) INTO work FROM jsonb_object_keys(p_members);
 IF work>p_work THEN
  RAISE EXCEPTION 'binding retention OLD member fold exhausted' USING ERRCODE='54000';
 END IF;
 FOR carrier IN SELECT key,value FROM jsonb_each(p_verified->'bindings') LOOP
  work:=work+1;
  IF work>p_work THEN
   RAISE EXCEPTION 'binding retention OLD member fold exhausted' USING ERRCODE='54000';
  END IF;$edit$,$edit$ FOR carrier IN SELECT key,value FROM jsonb_each(p_verified->'bindings') LOOP
  work:=work+1;$edit$),
  jsonb_build_array($edit$ object_key text; subject text; rel text; source jsonb; fact jsonb; fact_key text; member_key text;
 matched text[]:=ARRAY[]::text[];$edit$,$edit$ object_key text; subject text; rel text; source jsonb; fact jsonb; fact_key text;$edit$))),
 ('_authority_metadata_binding_old_plan_v1(jsonb,jsonb,text[],jsonb,integer)','4017cdc1c766d4dcb6a428f4336c1067850d0e7e3ce8d3e5c57cfaf3ea16b7b3','832ed5fb141578f27509074e2adbbc3959ed9767435c77c69084ba3b029d7c5a',jsonb_build_array(
  jsonb_build_array($edit$   coordinate:=jsonb_build_array(member->>'object_type',member->>'object_id')::text;
   IF NOT (p_partition->'affected') ? coordinate THEN CONTINUE; END IF;
   graph:=p_partition->'affected'->coordinate->'graph';
   IF jsonb_typeof(graph) IS DISTINCT FROM 'object' OR member->>'binding_id' IS DISTINCT FROM binding_id$edit$,$edit$   graph:=p_partition->'affected'->(jsonb_build_array(member->>'object_type',member->>'object_id')::text)->'graph';
   IF graph IS NULL THEN CONTINUE; END IF;
   IF member->>'binding_id' IS DISTINCT FROM binding_id$edit$)))
 ) AS patches(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'binding OLD lifetime predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding OLD lifetime patch differs for %',fn USING ERRCODE='55000';
   END IF;
   body:=replace(body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'binding OLD lifetime body differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,original,body);
 END LOOP;
END;
$binding_old_lifetime$;
-- +goose StatementEnd
