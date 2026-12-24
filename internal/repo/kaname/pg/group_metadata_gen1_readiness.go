// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

const groupGen1GuardFunctions = `
  ('kaname._authority_group_gen1_cross_scope_v1(text,text,jsonb,jsonb,timestamptz)','52e9bd0b585e2eb16169f062e4ffe968e23a6158236773865716238e298a484c','sql','s','boolean',false,false),
  ('kaname._authority_group_gen1_container_v1(text,text,jsonb,text,text,text,jsonb,jsonb,jsonb,jsonb)','ffdfb7febf382a88a34fb05d8f30e5590dbc5794db63f5f3a4212daf81385cc7','sql','s','boolean',false,false),
  ('kaname._authority_group_gen1_old_cover_v1(text,text,jsonb,jsonb,timestamptz)','78f980542771d35e0770d7018226e15b99fd5b2826addf7bd5121f222c1e7ddd','sql','s','boolean',false,false),
  ('kaname._authority_group_gen1_label_guard_v1()',(CASE WHEN to_regprocedure('kaname.authority_group_gen1_protected_ready_v1(oid,text)') IS NULL THEN 'abca09d5dd741118ad95d861779862e9ca26aae26cb7a3e48f0603b2ccc7fb48' ELSE '08d0a63ba0dbae5240adeaeb35f2ffc7f9acf16b934cc7e3b4644571020b4e21' END),'plpgsql','v','trigger',true,false)`
const groupGen1BaseWriterFunctions = `
  ('kaname._authority_metadata_group_ordinary_outputs_v1(jsonb,jsonb,text,text,bigint)','8cc35b4c04c74912a9712630caf9f6adcd61b7868c4b54457c15746498b51f39','plpgsql','s','jsonb',false,false),
  ('kaname.authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)','d0a6dd9ed217ef8079a112106881b1dc89f90a7dd7d0c335bb33372552d14751','plpgsql','v','timestamptz',true,true),
  ('kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)','505a27d677f95829cad4acc7b892d2fe4593406976e3cb9274ed5ffbc3208e3b','plpgsql','v','jsonb',true,true)`

const groupGen1WriterFunctions = groupGen1BaseWriterFunctions + `,
  ('kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)','b2ab5308c79f3a2e4d261fa486db40492596debb363b9b52df9dcaff19b1e052','plpgsql','v','jsonb',true,true),
  ('kaname.authority_group_gen1_metadata_install_v1()','28b96fc372d956530adb2eb5f9bcbacd90921b1b9f41af2c93e09bf006ed75d1','plpgsql','v','void',false,false)`

const groupGen1ProtectedFunctions = `
  ('kaname._authority_group_gen1_protected_entry_v1(jsonb)','73e98c9abfa7fe0514fd08c647f40cdd3231ad49fe1090c2f821c0ecc8a04ba8','plpgsql','v','jsonb',false,false),
  ('kaname._authority_group_metadata_profile_v1(jsonb,text,text,text)','d25ed63ddf53b4489cda3e928ddebdd3974c78640dd119038a07d3002dbb133d','plpgsql','v','boolean',false,false),
  ('kaname.authority_group_gen1_protected_ready_v1(oid,text)','ee7600c830ba2e922b39d387fbd7441f5485f15f65ba6588fd066846290819b8','plpgsql','s','boolean',true,true),
  ('kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)','47b51cf686b80dea5d9e6d71a7ef5c2d0c5030a7d6208d2243ff9b7366fc4f29','plpgsql','v','jsonb',true,true),
  ('kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)','392c977580094604132b497f5084e026dd5316220d5e1e690e554354364ec790','plpgsql','v','jsonb',true,true),
  ('kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)','a160ef57c54eec6f7faf42fa11f9e215e00bab729f74a8ca5fcccce026ec683b','plpgsql','v','jsonb',true,true),
  ('kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)','301d92b203175dc9e4537c62f572a52d51ee867b220df174d057d61b904ca25d','plpgsql','v','jsonb',true,true),
  ('kaname.authority_group_gen1_protected_write_v1(text,timestamptz)','0112ea93df8e494234ed4899055bb43dad396d8414efef28dee8c16af32018db','plpgsql','v','jsonb',true,true)`

const groupGen1ContractStart = `WITH expected(signature,digest,lang,vol,result,definer,exported) AS (VALUES `
const groupGen1Verify = `), authority_owner AS (
 SELECT c.relowner,n.oid AS namespace FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='kaname' AND c.relname='authority_writer_protocol' AND c.relowner=n.nspowner
), verified AS (
 SELECT p.oid FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=to_regprocedure(e.signature)
 JOIN authority_owner o ON o.relowner=p.proowner AND p.pronamespace=o.namespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname=e.lang
 WHERE p.prokind='f' AND p.prosecdef=e.definer AND p.provolatile=e.vol::"char" AND p.proparallel='u'
 AND p.prorettype=to_regtype(e.result) AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
 AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname AND other.oid<>p.oid)
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   WHERE a.grantee<>p.proowner AND (NOT e.exported OR a.grantee<>session_user::regrole OR a.grantor<>p.proowner OR a.is_grantable))
 AND (NOT e.exported OR has_function_privilege(session_user,p.oid,'EXECUTE'))
)
SELECT (SELECT count(*) FROM verified)=(SELECT count(*) FROM expected)
 AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.groups'::regclass
   AND t.tgname='group_gen1_metadata_grant' AND t.tgfoid='kaname._authority_group_gen1_label_guard_v1()'::regprocedure
   AND t.tgenabled='O' AND t.tgtype=17 AND NOT t.tgisinternal AND t.tgattr=''::int2vector
   AND substring(pg_get_triggerdef(t.oid,false) FROM ' WHEN (.*) EXECUTE FUNCTION ')='((old.labels IS DISTINCT FROM new.labels))')`

const groupGen1GuardSQL = groupGen1ContractStart + groupGen1GuardFunctions + groupGen1Verify
const groupGen1EnrollmentEnd = "," + groupGen1ProtectedFunctions + groupGen1Verify + `
 AND current_user=session_user AND kaname.authority_role_actor_pair_ready_v1($1,$2)
 AND kaname.authority_staged_contract_validate_v3()
 AND kaname.authority_group_gen1_protected_ready_v1($1,$2)
 AND NOT has_any_column_privilege(current_user,'kaname.groups','UPDATE')`

const groupGen1EnrollmentSQL = groupGen1ContractStart + groupGen1GuardFunctions + "," + groupGen1WriterFunctions + groupGen1EnrollmentEnd
