-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_gen1_protected_entry_v1(p_proof jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $entry$
DECLARE storage oid; claim jsonb; seat jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
       OR p_proof->>'writer_contract' IS DISTINCT FROM '1' OR p_proof->>'mode' IS DISTINCT FROM 'global'
       OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN RETURN NULL; END IF;
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL OR p_proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
       OR has_any_column_privilege(session_user,'kaname.groups','UPDATE') THEN RETURN NULL; END IF;
    storage:=to_regclass('pg_temp.kaname_group_gen1_protected_entry');
    IF storage IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c
        WHERE c.oid=storage AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
          AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid)
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute at
              CROSS JOIN LATERAL aclexplode(at.attacl) a WHERE at.attrelid=c.oid AND a.grantee<>c.relowner)) THEN RETURN NULL; END IF;
    SELECT e.claim INTO STRICT claim FROM ONLY pg_temp.kaname_group_gen1_protected_entry e WHERE e.singleton;
    IF nullif(p_proof->>'nonce','') IS NULL OR claim->'nonce' IS DISTINCT FROM p_proof->'nonce'
       OR claim->'backend' IS DISTINCT FROM p_proof->'backend'
       OR claim->'transaction_id' IS DISTINCT FROM p_proof->'transaction_id'
       OR claim->'seat' IS DISTINCT FROM seat
       OR kaname.authority_role_actor_pair_ready_v1((claim->>'runtime')::oid,claim->>'login') IS DISTINCT FROM true THEN
        RETURN NULL;
    END IF;
    RETURN claim;
END;
$entry$;

CREATE FUNCTION kaname._authority_group_metadata_profile_v1(p_proof jsonb,p_group text,p_actor_type text,p_actor_id text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $profile$
DECLARE claim jsonb;
BEGIN
    IF p_proof->>'writer_contract'='2' AND p_proof->>'purpose'='decision' THEN RETURN true; END IF;
    claim:=kaname._authority_group_gen1_protected_entry_v1(p_proof);
    RETURN claim IS NOT NULL AND (p_group IS NULL OR claim->>'group' IS NOT DISTINCT FROM p_group)
        AND (p_actor_type IS NULL OR claim#>>'{actor,type}' IS NOT DISTINCT FROM p_actor_type)
        AND (p_actor_id IS NULL OR claim#>>'{actor,id}' IS NOT DISTINCT FROM p_actor_id);
END;
$profile$;

CREATE FUNCTION kaname.authority_group_gen1_protected_ready_v1(p_runtime oid,p_login text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
BEGIN
    RETURN kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS TRUE
        AND NOT has_any_column_privilege(session_user,'kaname.groups','UPDATE')
        AND kaname._authority_full_contract_storage_v3() IS TRUE
        AND kaname._authority_metadata_group_exports_v1(NULL,false) IS NOT NULL
        AND kaname.authority_access_label_storage_valid_v1() IS TRUE;
END;
$ready$;

CREATE FUNCTION kaname.authority_group_gen1_protected_prepare_v1(
    p_actor jsonb,p_id text,p_physical jsonb,p_patch jsonb,p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_policy jsonb,p_runtime oid,p_login text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE seat jsonb; proof jsonb; entered timestamptz; recipient record; storage oid; cost record;
    old_row jsonb; actor_type text; actor_id text;
    entry_rows constant integer:=16; entry_reads constant integer:=20; entry_work constant integer:=8;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS DISTINCT FROM true
       OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR has_any_column_privilege(session_user,'kaname.groups','UPDATE') THEN
        RAISE EXCEPTION 'group metadata enrollment changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    actor_type:=p_actor->>'type'; actor_id:=p_actor->>'id'; old_row:=p_physical->2;
    IF p_actor IS DISTINCT FROM jsonb_build_object('type',actor_type,'id',actor_id)
       OR coalesce(actor_type,'') NOT IN ('user','service_account') OR coalesce(actor_id,'') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR coalesce(p_id,'') COLLATE "C" !~ '^grp[a-zA-Z0-9_-]{1,61}$'
       OR jsonb_typeof(p_physical) IS DISTINCT FROM 'array' OR jsonb_array_length(p_physical)<>3
       OR coalesce(p_physical->>0,'')='' OR coalesce(p_physical->>1,'')='' OR old_row->>'id' IS DISTINCT FROM p_id
       OR jsonb_typeof(p_patch) IS DISTINCT FROM 'object' OR octet_length(p_patch::text)>1048576
       OR p_patch-ARRAY['name','description','labels','access_labels']<>'{}'::jsonb
       OR kaname.access_labels_valid_v1(p_patch->'access_labels') IS DISTINCT FROM true
       OR p_patch->'access_labels' IS NOT DISTINCT FROM old_row->'access_labels'
       OR (p_patch ? 'name' AND (jsonb_typeof(p_patch->'name') IS DISTINCT FROM 'string'
           OR (p_patch->>'name') COLLATE "C" !~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'))
       OR (p_patch ? 'description' AND (jsonb_typeof(p_patch->'description') IS DISTINCT FROM 'string' OR length(p_patch->>'description')>256))
       OR (p_patch ? 'labels' AND (jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'
           OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true
           OR EXISTS(SELECT FROM jsonb_each(p_patch->'labels') v WHERE jsonb_typeof(v.value)<>'string')))
       OR to_regclass('pg_temp.kaname_group_gen1_protected_entry') IS NOT NULL THEN
        RAISE EXCEPTION 'invalid protected group metadata patch' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN entry_rows+2 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN entry_reads+4 AND 4096
       OR p_work IS NULL OR p_work NOT BETWEEN entry_work+4 AND 400000 THEN
        RAISE EXCEPTION 'protected group metadata entry budget exhausted' USING ERRCODE='54000';
    END IF;
    entered:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','group','id',p_id)),
        'resource',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'kind' IS DISTINCT FROM 'resource'
       OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
       OR nullif(proof->>'nonce','') IS NULL
       OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group metadata participant changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;

    -- The catalog graph for iam.group has its own account and the cluster.
    -- Retention and Grant share that native footprint. Hold the negative
    -- predicate through commit so unsupported stored edges cannot add scope.
    LOCK TABLE ONLY kaname.resource_parent_edge IN SHARE MODE NOWAIT;
    IF EXISTS (SELECT FROM ONLY kaname.resource_parent_edge e WHERE (e.object_type,e.object_id)=('iam_group',p_id)
       AND (e.parent_type,e.parent_id,e.depth) NOT IN (('account',old_row->>'account_id',1),('cluster','cluster_root',2)))
       OR EXISTS (SELECT FROM ONLY kaname.resource_parent_edge e WHERE (e.parent_type,e.parent_id)=('iam_group',p_id)) THEN
        RAISE EXCEPTION 'group metadata Grant scope unconfirmed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_grant';
    END IF;
    -- Group's row triggers write these epochs. Take the stronger locks
    -- before the final clock and before they could need an upgrade.
    PERFORM FROM ONLY kaname.authority_policy_epoch WHERE key='group:'||p_id FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata epoch absent' USING ERRCODE='40001'; END IF;
    PERFORM FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata binding root absent' USING ERRCODE='40001'; END IF;
    PERFORM FROM ONLY kaname.authority_binding_epoch WHERE scope=old_row->>'account_id' FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'group metadata account epoch absent' USING ERRCODE='40001'; END IF;

    CREATE TEMP TABLE kaname_group_gen1_protected_entry(singleton boolean PRIMARY KEY CHECK(singleton),claim jsonb NOT NULL)
        ON COMMIT DROP;
    storage:='pg_temp.kaname_group_gen1_protected_entry'::regclass;
    FOR recipient IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid=storage AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_group_gen1_protected_entry FROM %s',
            CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
    END LOOP;
    INSERT INTO pg_temp.kaname_group_gen1_protected_entry VALUES(true,jsonb_build_object(
        'nonce',proof->'nonce','backend',proof->'backend','transaction_id',proof->'transaction_id',
        'seat',seat,'runtime',p_runtime,'login',p_login,'actor',p_actor,'group',p_id,'patch',p_patch));
    SELECT * INTO STRICT cost FROM kaname._authority_metadata_group_prepare_v1(
        p_id,p_physical->>0,p_physical->>1,old_row,p_patch->'access_labels',actor_type,actor_id,
        p_policy,ARRAY[]::text[],p_rows-entry_rows,p_reads-entry_reads,p_work-entry_work);
    RETURN jsonb_build_object('entered_at',entered,'rows',cost.used_rows+entry_rows,
        'reads',cost.used_reads+entry_reads,'work',cost.used_work+entry_work);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'protected group metadata source busy' USING ERRCODE='40001';
END;
$prepare$;

CREATE FUNCTION kaname.authority_group_gen1_protected_retention_v1(
    p_patch jsonb,p_rename boolean,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $retention$
DECLARE claim jsonb;
BEGIN
    claim:=kaname._authority_group_gen1_protected_entry_v1(kaname.authority_protocol_attestation());
    IF claim IS NULL OR claim->'patch' IS DISTINCT FROM p_patch
       OR claim->'actor' IS DISTINCT FROM jsonb_build_object('type',p_actor_type,'id',p_actor_id) THEN
        RAISE EXCEPTION 'group retention differs from participant entry' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    RETURN kaname._authority_metadata_group_retention_prepare_v1(p_patch,p_rename,p_actor_type,p_actor_id,p_rows,p_reads,p_work);
END;
$retention$;

CREATE FUNCTION kaname.authority_group_gen1_protected_reserve_v1(
    p_desired jsonb,p_audit text,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE claim jsonb; cost jsonb;
BEGIN
    claim:=kaname._authority_group_gen1_protected_entry_v1(kaname.authority_protocol_attestation());
    IF claim IS NULL OR claim->'actor' IS DISTINCT FROM jsonb_build_object('type',p_actor_type,'id',p_actor_id) THEN
        RAISE EXCEPTION 'group reserve differs from participant entry' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    IF p_reads IS NULL OR p_reads NOT BETWEEN 4 AND 4096 THEN
        RAISE EXCEPTION 'group metadata output lock budget exhausted' USING ERRCODE='54000';
    END IF;
    -- Keep the three reserved output keys vacant through the final write.
    LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.resource_journal, ONLY kaname.resource_reconcile_outbox
        IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    cost:=kaname._authority_metadata_group_compile_reserve_v1(p_desired,p_audit,p_actor_type,p_actor_id,p_rows,p_reads-3,p_work);
    RETURN jsonb_set(cost,'{reads}',to_jsonb((cost->>'reads')::integer+3));
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'group metadata output reservation busy' USING ERRCODE='40001';
END;
$reserve$;

CREATE FUNCTION kaname.authority_group_gen1_protected_accept_v1(p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $accept$
DECLARE claim jsonb;
BEGIN
    claim:=kaname._authority_group_gen1_protected_entry_v1(kaname.authority_protocol_attestation());
    IF claim IS NULL OR claim->'actor' IS DISTINCT FROM jsonb_build_object('type',p_actor_type,'id',p_actor_id) THEN
        RAISE EXCEPTION 'group acceptance differs from participant entry' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    PERFORM kaname.authority_scalar_sequence_finalize_v3();
    RETURN kaname._authority_metadata_group_accept_v1(p_actor_type,p_actor_id,p_rows,p_reads,p_work);
END;
$accept$;

CREATE FUNCTION kaname.authority_group_gen1_protected_write_v1(p_group text,p_decision timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $write$
DECLARE claim jsonb; proof jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    claim:=kaname._authority_group_gen1_protected_entry_v1(proof);
    IF claim IS NULL OR claim->>'group' IS DISTINCT FROM p_group OR p_decision IS NULL OR NOT isfinite(p_decision)
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR to_jsonb(p_decision) IS DISTINCT FROM proof->'decision_at' THEN
        RAISE EXCEPTION 'group write differs from participant decision' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    RETURN kaname._authority_metadata_group_write_v1(p_group);
END;
$write$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; recipient record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_group_gen1_protected_entry_v1(jsonb)'::regprocedure,
        'kaname._authority_group_metadata_profile_v1(jsonb,text,text,text)'::regprocedure,
        'kaname.authority_group_gen1_protected_ready_v1(oid,text)'::regprocedure,
        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)'::regprocedure
    ] LOOP
        FOR recipient IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- Both profiles share the verified Group program. Gen1 authorizes it only
-- through the private participant entry and the finite LOGIN exports.
-- +goose StatementBegin
DO $group_metadata$
DECLARE item record; edit jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group metadata predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_metadata_group_target_v1(text,text,text,jsonb,text,text,integer,integer)',
         'e967d350798baa9769e29bed0658f129497d9282e2880a967e32a06783908c71',
         '0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df',
         $edits$[
  [
    "OR proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'",
    "OR kaname._authority_group_metadata_profile_v1(proof,p_id,p_actor_type,p_actor_id) IS DISTINCT FROM true"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_target_hold_v1(text,text,integer,integer,integer)',
         'd6cc4e6f20c3bb21ab40663b8764ba42bf9702079ec5881701ead5fc6aca745d',
         '3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c',
         $edits$[
  [
    "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'",
    "kaname._authority_group_metadata_profile_v1(proof,v_group,p_actor_type,p_actor_id) IS DISTINCT FROM true"
  ],
  [
    "    FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP\n        IF has_column_privilege(invoker,'kaname.groups',column_name,'UPDATE') IS DISTINCT FROM true THEN\n            RAISE EXCEPTION 'group metadata write privilege missing' USING ERRCODE='42501';\n        END IF;\n    END LOOP;",
    "    IF proof->>'writer_contract'='2' THEN\n        FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP\n            IF has_column_privilege(invoker,'kaname.groups',column_name,'UPDATE') IS DISTINCT FROM true THEN\n                RAISE EXCEPTION 'group metadata write privilege missing' USING ERRCODE='42501';\n            END IF;\n        END LOOP;\n    END IF;"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_held_replay_v1(integer,integer,integer)',
         'f39c0e51902930b6efe63337f2962899c53ca66aecf9a97109e4d50051e55eac',
         '5d8a6c9c454ccc7c24e5d5d619803e422e69225eff217c907c169a9bd1d4e1aa',
         $edits$[
  [
    "root_type IS DISTINCT FROM 'iam.group' OR proof->>'purpose' IS DISTINCT FROM 'decision'\n    OR proof->>'writer_contract' IS DISTINCT FROM '2'",
    "root_type IS DISTINCT FROM 'iam.group' OR kaname._authority_group_metadata_profile_v1(proof,root_id,NULL,NULL) IS DISTINCT FROM true"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_compile_reserve_v1(jsonb,text,text,text,integer,integer,integer)',
         '7e08a2757b1aa0d3bf87b1f33ccd42a14ed5a9e5d18795aa251e1717cef011fc',
         '79d9494f513724c2650b83131a64a2998422dcdf69c0ee71e438f845a1def2a4',
         $edits$[
  [
    "OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'",
    "OR proof->>'kind' IS DISTINCT FROM 'resource'\n        OR kaname._authority_group_metadata_profile_v1(proof,NULL,p_actor_type,p_actor_id) IS DISTINCT FROM true"
  ],
  [
    "IF NOT coalesce(has_table_privilege((proof->>'invoker_oid')::oid,'kaname.audit_outbox','INSERT')",
    "IF proof->>'writer_contract'='2' AND NOT coalesce(has_table_privilege((proof->>'invoker_oid')::oid,'kaname.audit_outbox','INSERT')"
  ],
  [
    "IF FOUND THEN\n            RAISE unique_violation",
    "IF FOUND AND proof->>'writer_contract'='2' THEN\n            RAISE unique_violation"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_accept_v1(text,text,integer,integer,integer)',
         '1ef1a23ac0fdb61ec18b546a6a954ef88b19b6dc246b486164e75681860b10fb',
         'fbfb0a2ff2c2bac64b284b2818a1c3ef8c0f6f8f54426ceea9934c60b21ff487',
         $edits$[
  [
    "OR proof->>'writer_contract' IS DISTINCT FROM '2'\n  OR proof->>'purpose' IS DISTINCT FROM 'decision'",
    "OR kaname._authority_group_metadata_profile_v1(proof,NULL,p_actor_type,p_actor_id) IS DISTINCT FROM true"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_command_v1()',
         '3104067d898986dfd59143b0442236c26ee258fa8fa28e5783b299449b52e208',
         '44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e',
         $edits$[
  [
    "IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'consumer_abi' IS DISTINCT FROM '2'",
    "IF proof->>'kind' IS DISTINCT FROM 'resource'\n        OR kaname._authority_group_metadata_profile_v1(proof,NULL,NULL,NULL) IS DISTINCT FROM true\n        OR proof->>'consumer_abi' IS DISTINCT FROM '2'"
  ],
  [
    "IF coalesce(v_group,'') COLLATE",
    "IF kaname._authority_group_metadata_profile_v1(proof,v_group,actor->>'type',actor->>'id') IS DISTINCT FROM true\n        OR coalesce(v_group,'') COLLATE"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_write_v1(text)',
         '2c19a5ab2ebbcb2226c1670fe9dbc9bc062179ca45ed306c255c24964e5f9094',
         'b825c235cfd0007be69b5174111e333dc133b83845b70038896a6d86c41acdd3',
         $edits$[
  [
    "IF NOT coalesce(has_table_privilege(invoker,'kaname.groups','SELECT')",
    "IF kaname._authority_group_gen1_protected_entry_v1(kaname.authority_protocol_attestation()) IS NULL\n        AND NOT coalesce(has_table_privilege(invoker,'kaname.groups','SELECT')"
  ]
]$edits$::jsonb),
        ('_authority_group_gen1_label_guard_v1()',
         'abca09d5dd741118ad95d861779862e9ca26aae26cb7a3e48f0603b2ccc7fb48',
         '08d0a63ba0dbae5240adeaeb35f2ffc7f9acf16b934cc7e3b4644571020b4e21',
         $edits$[
  [
    "proof jsonb; seat jsonb; at_time",
    "proof jsonb; seat jsonb; command jsonb; at_time"
  ],
  [
    "        frozen:=kaname._authority_sequence_store_v3()->'frozen';\n        IF frozen->>'kind'='group.metadata.gen1'",
    "        frozen:=kaname._authority_sequence_store_v3()->'frozen';\n        IF frozen->>'mode'='group_access_labels' AND OLD.access_labels IS DISTINCT FROM NEW.access_labels\n           AND kaname._authority_group_metadata_profile_v1(proof,NEW.id,NULL,NULL) IS TRUE THEN\n            command:=kaname._authority_metadata_group_command_v1();\n            IF command->>'phase'='pending' AND command->'freshness_installed'='true'::jsonb\n               AND command->'old'=to_jsonb(OLD) AND command->'new'=to_jsonb(NEW)\n               AND command#>>'{physical,xmin}'=OLD.xmin::text\n               AND command#>>'{physical,ctid}'=OLD.ctid::text THEN RETURN NULL; END IF;\n        END IF;\n        IF frozen->>'kind'='group.metadata.gen1'"
  ]
]$edits$::jsonb),
        ('authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)',
         '9fe7fae7a9015c811156bc038cd9380ef799b0d64dbc60db397803fab2a58649',
         'd0a6dd9ed217ef8079a112106881b1dc89f90a7dd7d0c335bb33372552d14751',
         $edits$[
  [
    "OR NOT (p_patch ? 'labels') OR p_patch-ARRAY['name','description','labels']<>'{}'\n       OR jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'\n       OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true\n       OR EXISTS(SELECT FROM jsonb_each(p_patch->'labels') x WHERE jsonb_typeof(x.value)<>'string')",
    "OR p_patch-ARRAY['name','description','labels']<>'{}'\n       OR (p_patch ? 'labels' AND (jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'\n           OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true\n           OR EXISTS(SELECT FROM jsonb_each(p_patch->'labels') x WHERE jsonb_typeof(x.value)<>'string')))"
  ]
]$edits$::jsonb),
        ('authority_group_gen1_metadata_install_v1()',
         '6491df8f53bfe02b2158fe834e06a566c434dce13183d3084ac8d0d6268c57a5',
         '0e148361954c9ed89dffdeec1ef05aa43b407a40ede094aa37be155b08cacd44',
         $edits$[
  [
    "        'kaname._authority_group_gen1_cross_scope_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure,",
    "        'kaname.authority_group_gen1_protected_ready_v1(oid,text)'::regprocedure,\n        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)'::regprocedure,\n        'kaname._authority_group_gen1_cross_scope_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure,"
  ],
  [
    "            'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure) THEN",
    "            'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure,\n        'kaname.authority_group_gen1_protected_ready_v1(oid,text)'::regprocedure,\n        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)'::regprocedure) THEN"
  ]
]$edits$::jsonb),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])',
         'df3232eb665b48b383b72c0a97cbe3c7fefc2415b545826cee5850d553d2f870',
         'ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7',
         $edits$[
  [
    "        'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)',",
    "        'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)',\n        'kaname.authority_group_gen1_protected_ready_v1(oid,text)',\n        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)',"
  ]
]$edits$::jsonb),
        ('authority_metadata_group_access_label_ready_v2()',
         '617bedf30c26831f81eabf68481bc77971eed347f86714f16fa3908692dc2eea',
         '8f1af1f539854062042c52c37a0e82c319ad21ecd4cded364967b966d0e3146a',
         $edits$[
  [
    "abca09d5dd741118ad95d861779862e9ca26aae26cb7a3e48f0603b2ccc7fb48",
    "08d0a63ba0dbae5240adeaeb35f2ffc7f9acf16b934cc7e3b4644571020b4e21"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_exports_v1(oid,boolean)',
         '3234dd763c77c78dee8e3cd67984b6de014fd56bf43219a43146bbd4b01ce456',
         '1307de6abbb8f6e36092fbdf271583303253a9027f56226e6d4cd64754603659',
         $edits$[
  [
    "e967d350798baa9769e29bed0658f129497d9282e2880a967e32a06783908c71",
    "0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df"
  ],
  [
    "d6cc4e6f20c3bb21ab40663b8764ba42bf9702079ec5881701ead5fc6aca745d",
    "3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c"
  ],
  [
    "f39c0e51902930b6efe63337f2962899c53ca66aecf9a97109e4d50051e55eac",
    "5d8a6c9c454ccc7c24e5d5d619803e422e69225eff217c907c169a9bd1d4e1aa"
  ],
  [
    "7e08a2757b1aa0d3bf87b1f33ccd42a14ed5a9e5d18795aa251e1717cef011fc",
    "79d9494f513724c2650b83131a64a2998422dcdf69c0ee71e438f845a1def2a4"
  ],
  [
    "1ef1a23ac0fdb61ec18b546a6a954ef88b19b6dc246b486164e75681860b10fb",
    "fbfb0a2ff2c2bac64b284b2818a1c3ef8c0f6f8f54426ceea9934c60b21ff487"
  ],
  [
    "3104067d898986dfd59143b0442236c26ee258fa8fa28e5783b299449b52e208",
    "44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e"
  ],
  [
    "2c19a5ab2ebbcb2226c1670fe9dbc9bc062179ca45ed306c255c24964e5f9094",
    "b825c235cfd0007be69b5174111e333dc133b83845b70038896a6d86c41acdd3"
  ],
  [
    "    FOR entry IN SELECT * FROM (VALUES\n",
    "    FOR entry IN SELECT * FROM (VALUES\n        ('_authority_group_gen1_protected_entry_v1(jsonb)','73e98c9abfa7fe0514fd08c647f40cdd3231ad49fe1090c2f821c0ecc8a04ba8','plpgsql','v',false,'jsonb','p_proof'),\n        ('_authority_group_metadata_profile_v1(jsonb,text,text,text)','d25ed63ddf53b4489cda3e928ddebdd3974c78640dd119038a07d3002dbb133d','plpgsql','v',false,'boolean','p_proof,p_group,p_actor_type,p_actor_id'),\n"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()','511b2949998df1fa4d9ab968ffb89074f6358409ee664df4e9b9fa31e092aba4','bff93e6d9101ec626c78a325394fc3084cc774e28814811d036b8866c968b5cc',
         $cascade_edits$[
 [
  "3104067d898986dfd59143b0442236c26ee258fa8fa28e5783b299449b52e208",
  "44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e"
 ],
 [
  "df3232eb665b48b383b72c0a97cbe3c7fefc2415b545826cee5850d553d2f870",
  "ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7"
 ],
 [
  "3234dd763c77c78dee8e3cd67984b6de014fd56bf43219a43146bbd4b01ce456",
  "1307de6abbb8f6e36092fbdf271583303253a9027f56226e6d4cd64754603659"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','d8ce4c06c50e8fed9042e5cf02204840cf2bf21649372f3da018ccd3363e7e9d','61a5f487f98be29d0a0e9ce6b98ba89a07164a09a572237cb8d59d66d7c79758',
         $cascade_edits$[
 [
  "511b2949998df1fa4d9ab968ffb89074f6358409ee664df4e9b9fa31e092aba4",
  "bff93e6d9101ec626c78a325394fc3084cc774e28814811d036b8866c968b5cc"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','390a4189eda839804dd975cc932ebfff12169a7a62f851837e300f89bc793847','9a89ef6592665a7e359566fcedb739a4d2835f6979edaaf853845bc03e88b92b',
         $cascade_edits$[
 [
  "511b2949998df1fa4d9ab968ffb89074f6358409ee664df4e9b9fa31e092aba4",
  "bff93e6d9101ec626c78a325394fc3084cc774e28814811d036b8866c968b5cc"
 ],
 [
  "d8ce4c06c50e8fed9042e5cf02204840cf2bf21649372f3da018ccd3363e7e9d",
  "61a5f487f98be29d0a0e9ce6b98ba89a07164a09a572237cb8d59d66d7c79758"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','af9e04e849c2dd81102e4deb12f93d968383abdd623f7784887bdbcb5157345d','8ef2ec5ad1ff5ec06a6ea902768a8a9f98ddd16bebd708f87e66987cfdc0d1df',
         $cascade_edits$[
 [
  "d8ce4c06c50e8fed9042e5cf02204840cf2bf21649372f3da018ccd3363e7e9d",
  "61a5f487f98be29d0a0e9ce6b98ba89a07164a09a572237cb8d59d66d7c79758"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','90e39236e33e93217d208a51d459bf03a3c6df569a322871ab92329aae89eaea','7a4ea402aa07924bd7ce8488603079da414cc8e216cbd9117d33b625e9d18b4a',
         $cascade_edits$[
 [
  "af9e04e849c2dd81102e4deb12f93d968383abdd623f7784887bdbcb5157345d",
  "8ef2ec5ad1ff5ec06a6ea902768a8a9f98ddd16bebd708f87e66987cfdc0d1df"
 ]
]$cascade_edits$::jsonb)
    ) AS expected(signature,before_digest,after_digest,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO original,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'owned group metadata function is absent: %', item.signature USING ERRCODE='55000';
        END IF;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest THEN
            RAISE EXCEPTION 'group metadata predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF (length(rewritten)-length(replace(rewritten,edit->>0,'')))/length(edit->>0)<>1 THEN
                RAISE EXCEPTION 'group metadata replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'group metadata body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0 THEN
            RAISE EXCEPTION 'group metadata function delimiter differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'group metadata installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_metadata_group_exports_v1(NULL,false) IS NULL THEN
        RAISE EXCEPTION 'group metadata storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$group_metadata$;
-- +goose StatementEnd

SELECT kaname.authority_group_gen1_metadata_install_v1();

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $group_metadata$
DECLARE item record; edit jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group metadata predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','7a4ea402aa07924bd7ce8488603079da414cc8e216cbd9117d33b625e9d18b4a','90e39236e33e93217d208a51d459bf03a3c6df569a322871ab92329aae89eaea',
         $cascade_edits$[
 [
  "8ef2ec5ad1ff5ec06a6ea902768a8a9f98ddd16bebd708f87e66987cfdc0d1df",
  "af9e04e849c2dd81102e4deb12f93d968383abdd623f7784887bdbcb5157345d"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','8ef2ec5ad1ff5ec06a6ea902768a8a9f98ddd16bebd708f87e66987cfdc0d1df','af9e04e849c2dd81102e4deb12f93d968383abdd623f7784887bdbcb5157345d',
         $cascade_edits$[
 [
  "61a5f487f98be29d0a0e9ce6b98ba89a07164a09a572237cb8d59d66d7c79758",
  "d8ce4c06c50e8fed9042e5cf02204840cf2bf21649372f3da018ccd3363e7e9d"
 ]
]$cascade_edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','9a89ef6592665a7e359566fcedb739a4d2835f6979edaaf853845bc03e88b92b','390a4189eda839804dd975cc932ebfff12169a7a62f851837e300f89bc793847',
         $cascade_edits$[
 [
  "61a5f487f98be29d0a0e9ce6b98ba89a07164a09a572237cb8d59d66d7c79758",
  "d8ce4c06c50e8fed9042e5cf02204840cf2bf21649372f3da018ccd3363e7e9d"
 ],
 [
  "bff93e6d9101ec626c78a325394fc3084cc774e28814811d036b8866c968b5cc",
  "511b2949998df1fa4d9ab968ffb89074f6358409ee664df4e9b9fa31e092aba4"
 ]
]$cascade_edits$::jsonb),
        ('_authority_full_contract_storage_v3()','61a5f487f98be29d0a0e9ce6b98ba89a07164a09a572237cb8d59d66d7c79758','d8ce4c06c50e8fed9042e5cf02204840cf2bf21649372f3da018ccd3363e7e9d',
         $cascade_edits$[
 [
  "bff93e6d9101ec626c78a325394fc3084cc774e28814811d036b8866c968b5cc",
  "511b2949998df1fa4d9ab968ffb89074f6358409ee664df4e9b9fa31e092aba4"
 ]
]$cascade_edits$::jsonb),
        ('_authority_crud_storage_v3()','bff93e6d9101ec626c78a325394fc3084cc774e28814811d036b8866c968b5cc','511b2949998df1fa4d9ab968ffb89074f6358409ee664df4e9b9fa31e092aba4',
         $cascade_edits$[
 [
  "1307de6abbb8f6e36092fbdf271583303253a9027f56226e6d4cd64754603659",
  "3234dd763c77c78dee8e3cd67984b6de014fd56bf43219a43146bbd4b01ce456"
 ],
 [
  "ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7",
  "df3232eb665b48b383b72c0a97cbe3c7fefc2415b545826cee5850d553d2f870"
 ],
 [
  "44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e",
  "3104067d898986dfd59143b0442236c26ee258fa8fa28e5783b299449b52e208"
 ]
]$cascade_edits$::jsonb),
        ('_authority_metadata_group_exports_v1(oid,boolean)',
         '1307de6abbb8f6e36092fbdf271583303253a9027f56226e6d4cd64754603659',
         '3234dd763c77c78dee8e3cd67984b6de014fd56bf43219a43146bbd4b01ce456',
         $edits$[
  [
    "    FOR entry IN SELECT * FROM (VALUES\n        ('_authority_group_gen1_protected_entry_v1(jsonb)','73e98c9abfa7fe0514fd08c647f40cdd3231ad49fe1090c2f821c0ecc8a04ba8','plpgsql','v',false,'jsonb','p_proof'),\n        ('_authority_group_metadata_profile_v1(jsonb,text,text,text)','d25ed63ddf53b4489cda3e928ddebdd3974c78640dd119038a07d3002dbb133d','plpgsql','v',false,'boolean','p_proof,p_group,p_actor_type,p_actor_id'),\n",
    "    FOR entry IN SELECT * FROM (VALUES\n"
  ],
  [
    "b825c235cfd0007be69b5174111e333dc133b83845b70038896a6d86c41acdd3",
    "2c19a5ab2ebbcb2226c1670fe9dbc9bc062179ca45ed306c255c24964e5f9094"
  ],
  [
    "44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e",
    "3104067d898986dfd59143b0442236c26ee258fa8fa28e5783b299449b52e208"
  ],
  [
    "fbfb0a2ff2c2bac64b284b2818a1c3ef8c0f6f8f54426ceea9934c60b21ff487",
    "1ef1a23ac0fdb61ec18b546a6a954ef88b19b6dc246b486164e75681860b10fb"
  ],
  [
    "79d9494f513724c2650b83131a64a2998422dcdf69c0ee71e438f845a1def2a4",
    "7e08a2757b1aa0d3bf87b1f33ccd42a14ed5a9e5d18795aa251e1717cef011fc"
  ],
  [
    "5d8a6c9c454ccc7c24e5d5d619803e422e69225eff217c907c169a9bd1d4e1aa",
    "f39c0e51902930b6efe63337f2962899c53ca66aecf9a97109e4d50051e55eac"
  ],
  [
    "3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c",
    "d6cc4e6f20c3bb21ab40663b8764ba42bf9702079ec5881701ead5fc6aca745d"
  ],
  [
    "0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df",
    "e967d350798baa9769e29bed0658f129497d9282e2880a967e32a06783908c71"
  ]
]$edits$::jsonb),
        ('authority_metadata_group_access_label_ready_v2()',
         '8f1af1f539854062042c52c37a0e82c319ad21ecd4cded364967b966d0e3146a',
         '617bedf30c26831f81eabf68481bc77971eed347f86714f16fa3908692dc2eea',
         $edits$[
  [
    "08d0a63ba0dbae5240adeaeb35f2ffc7f9acf16b934cc7e3b4644571020b4e21",
    "abca09d5dd741118ad95d861779862e9ca26aae26cb7a3e48f0603b2ccc7fb48"
  ]
]$edits$::jsonb),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])',
         'ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7',
         'df3232eb665b48b383b72c0a97cbe3c7fefc2415b545826cee5850d553d2f870',
         $edits$[
  [
    "        'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)',\n        'kaname.authority_group_gen1_protected_ready_v1(oid,text)',\n        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)',\n        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)',",
    "        'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)',"
  ]
]$edits$::jsonb),
        ('authority_group_gen1_metadata_install_v1()',
         '0e148361954c9ed89dffdeec1ef05aa43b407a40ede094aa37be155b08cacd44',
         '6491df8f53bfe02b2158fe834e06a566c434dce13183d3084ac8d0d6268c57a5',
         $edits$[
  [
    "            'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure,\n        'kaname.authority_group_gen1_protected_ready_v1(oid,text)'::regprocedure,\n        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)'::regprocedure) THEN",
    "            'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure) THEN"
  ],
  [
    "        'kaname.authority_group_gen1_protected_ready_v1(oid,text)'::regprocedure,\n        'kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer)'::regprocedure,\n        'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)'::regprocedure,\n        'kaname._authority_group_gen1_cross_scope_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure,",
    "        'kaname._authority_group_gen1_cross_scope_v1(text,text,jsonb,jsonb,timestamptz)'::regprocedure,"
  ]
]$edits$::jsonb),
        ('authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)',
         'd0a6dd9ed217ef8079a112106881b1dc89f90a7dd7d0c335bb33372552d14751',
         '9fe7fae7a9015c811156bc038cd9380ef799b0d64dbc60db397803fab2a58649',
         $edits$[
  [
    "OR p_patch-ARRAY['name','description','labels']<>'{}'\n       OR (p_patch ? 'labels' AND (jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'\n           OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true\n           OR EXISTS(SELECT FROM jsonb_each(p_patch->'labels') x WHERE jsonb_typeof(x.value)<>'string')))",
    "OR NOT (p_patch ? 'labels') OR p_patch-ARRAY['name','description','labels']<>'{}'\n       OR jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'\n       OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true\n       OR EXISTS(SELECT FROM jsonb_each(p_patch->'labels') x WHERE jsonb_typeof(x.value)<>'string')"
  ]
]$edits$::jsonb),
        ('_authority_group_gen1_label_guard_v1()',
         '08d0a63ba0dbae5240adeaeb35f2ffc7f9acf16b934cc7e3b4644571020b4e21',
         'abca09d5dd741118ad95d861779862e9ca26aae26cb7a3e48f0603b2ccc7fb48',
         $edits$[
  [
    "        frozen:=kaname._authority_sequence_store_v3()->'frozen';\n        IF frozen->>'mode'='group_access_labels' AND OLD.access_labels IS DISTINCT FROM NEW.access_labels\n           AND kaname._authority_group_metadata_profile_v1(proof,NEW.id,NULL,NULL) IS TRUE THEN\n            command:=kaname._authority_metadata_group_command_v1();\n            IF command->>'phase'='pending' AND command->'freshness_installed'='true'::jsonb\n               AND command->'old'=to_jsonb(OLD) AND command->'new'=to_jsonb(NEW)\n               AND command#>>'{physical,xmin}'=OLD.xmin::text\n               AND command#>>'{physical,ctid}'=OLD.ctid::text THEN RETURN NULL; END IF;\n        END IF;\n        IF frozen->>'kind'='group.metadata.gen1'",
    "        frozen:=kaname._authority_sequence_store_v3()->'frozen';\n        IF frozen->>'kind'='group.metadata.gen1'"
  ],
  [
    "proof jsonb; seat jsonb; command jsonb; at_time",
    "proof jsonb; seat jsonb; at_time"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_write_v1(text)',
         'b825c235cfd0007be69b5174111e333dc133b83845b70038896a6d86c41acdd3',
         '2c19a5ab2ebbcb2226c1670fe9dbc9bc062179ca45ed306c255c24964e5f9094',
         $edits$[
  [
    "IF kaname._authority_group_gen1_protected_entry_v1(kaname.authority_protocol_attestation()) IS NULL\n        AND NOT coalesce(has_table_privilege(invoker,'kaname.groups','SELECT')",
    "IF NOT coalesce(has_table_privilege(invoker,'kaname.groups','SELECT')"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_command_v1()',
         '44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e',
         '3104067d898986dfd59143b0442236c26ee258fa8fa28e5783b299449b52e208',
         $edits$[
  [
    "IF kaname._authority_group_metadata_profile_v1(proof,v_group,actor->>'type',actor->>'id') IS DISTINCT FROM true\n        OR coalesce(v_group,'') COLLATE",
    "IF coalesce(v_group,'') COLLATE"
  ],
  [
    "IF proof->>'kind' IS DISTINCT FROM 'resource'\n        OR kaname._authority_group_metadata_profile_v1(proof,NULL,NULL,NULL) IS DISTINCT FROM true\n        OR proof->>'consumer_abi' IS DISTINCT FROM '2'",
    "IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'writer_contract' IS DISTINCT FROM '2'\n        OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'consumer_abi' IS DISTINCT FROM '2'"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_accept_v1(text,text,integer,integer,integer)',
         'fbfb0a2ff2c2bac64b284b2818a1c3ef8c0f6f8f54426ceea9934c60b21ff487',
         '1ef1a23ac0fdb61ec18b546a6a954ef88b19b6dc246b486164e75681860b10fb',
         $edits$[
  [
    "OR kaname._authority_group_metadata_profile_v1(proof,NULL,p_actor_type,p_actor_id) IS DISTINCT FROM true",
    "OR proof->>'writer_contract' IS DISTINCT FROM '2'\n  OR proof->>'purpose' IS DISTINCT FROM 'decision'"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_compile_reserve_v1(jsonb,text,text,text,integer,integer,integer)',
         '79d9494f513724c2650b83131a64a2998422dcdf69c0ee71e438f845a1def2a4',
         '7e08a2757b1aa0d3bf87b1f33ccd42a14ed5a9e5d18795aa251e1717cef011fc',
         $edits$[
  [
    "IF FOUND AND proof->>'writer_contract'='2' THEN\n            RAISE unique_violation",
    "IF FOUND THEN\n            RAISE unique_violation"
  ],
  [
    "IF proof->>'writer_contract'='2' AND NOT coalesce(has_table_privilege((proof->>'invoker_oid')::oid,'kaname.audit_outbox','INSERT')",
    "IF NOT coalesce(has_table_privilege((proof->>'invoker_oid')::oid,'kaname.audit_outbox','INSERT')"
  ],
  [
    "OR proof->>'kind' IS DISTINCT FROM 'resource'\n        OR kaname._authority_group_metadata_profile_v1(proof,NULL,p_actor_type,p_actor_id) IS DISTINCT FROM true",
    "OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_held_replay_v1(integer,integer,integer)',
         '5d8a6c9c454ccc7c24e5d5d619803e422e69225eff217c907c169a9bd1d4e1aa',
         'f39c0e51902930b6efe63337f2962899c53ca66aecf9a97109e4d50051e55eac',
         $edits$[
  [
    "root_type IS DISTINCT FROM 'iam.group' OR kaname._authority_group_metadata_profile_v1(proof,root_id,NULL,NULL) IS DISTINCT FROM true",
    "root_type IS DISTINCT FROM 'iam.group' OR proof->>'purpose' IS DISTINCT FROM 'decision'\n    OR proof->>'writer_contract' IS DISTINCT FROM '2'"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_target_hold_v1(text,text,integer,integer,integer)',
         '3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c',
         'd6cc4e6f20c3bb21ab40663b8764ba42bf9702079ec5881701ead5fc6aca745d',
         $edits$[
  [
    "    IF proof->>'writer_contract'='2' THEN\n        FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP\n            IF has_column_privilege(invoker,'kaname.groups',column_name,'UPDATE') IS DISTINCT FROM true THEN\n                RAISE EXCEPTION 'group metadata write privilege missing' USING ERRCODE='42501';\n            END IF;\n        END LOOP;\n    END IF;",
    "    FOREACH column_name IN ARRAY ARRAY['name','description','labels','access_labels'] LOOP\n        IF has_column_privilege(invoker,'kaname.groups',column_name,'UPDATE') IS DISTINCT FROM true THEN\n            RAISE EXCEPTION 'group metadata write privilege missing' USING ERRCODE='42501';\n        END IF;\n    END LOOP;"
  ],
  [
    "kaname._authority_group_metadata_profile_v1(proof,v_group,p_actor_type,p_actor_id) IS DISTINCT FROM true",
    "proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'"
  ]
]$edits$::jsonb),
        ('_authority_metadata_group_target_v1(text,text,text,jsonb,text,text,integer,integer)',
         '0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df',
         'e967d350798baa9769e29bed0658f129497d9282e2880a967e32a06783908c71',
         $edits$[
  [
    "OR kaname._authority_group_metadata_profile_v1(proof,p_id,p_actor_type,p_actor_id) IS DISTINCT FROM true",
    "OR proof->>'purpose' IS DISTINCT FROM 'decision'\n        OR proof->>'writer_contract' IS DISTINCT FROM '2'"
  ]
]$edits$::jsonb)
    ) AS expected(signature,before_digest,after_digest,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO original,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'owned group metadata function is absent: %', item.signature USING ERRCODE='55000';
        END IF;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest THEN
            RAISE EXCEPTION 'group metadata predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF (length(rewritten)-length(replace(rewritten,edit->>0,'')))/length(edit->>0)<>1 THEN
                RAISE EXCEPTION 'group metadata replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'group metadata body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0 THEN
            RAISE EXCEPTION 'group metadata function delimiter differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.after_digest THEN
            RAISE EXCEPTION 'group metadata installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_metadata_group_exports_v1(NULL,false) IS NULL THEN
        RAISE EXCEPTION 'group metadata storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$group_metadata$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_group_gen1_protected_write_v1(text,timestamptz);
DROP FUNCTION kaname.authority_group_gen1_protected_accept_v1(text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_group_gen1_protected_reserve_v1(jsonb,text,text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_group_gen1_protected_retention_v1(jsonb,boolean,text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_group_gen1_protected_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer);
DROP FUNCTION kaname.authority_group_gen1_protected_ready_v1(oid,text);
DROP FUNCTION kaname._authority_group_metadata_profile_v1(jsonb,text,text,text);
DROP FUNCTION kaname._authority_group_gen1_protected_entry_v1(jsonb);
