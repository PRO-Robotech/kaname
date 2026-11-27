-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- Only the runtime side of the enrolled pair opens the Gen1 registration
-- transaction. The typed participant is a prerequisite for observing the
-- deletion. The physical trigger and exact transform supply the evidence.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_participant_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $participant$
DECLARE proof jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF session_user=current_user
      OR kaname.authority_staged_contract_validate_v3() IS DISTINCT FROM true
      OR kaname.authority_role_gen1_installation_required_v1() IS DISTINCT FROM true THEN
        RETURN NULL;
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract'='1' AND proof->>'mode'='global'
      AND proof->>'kind'='resource' AND proof->>'purpose'='participant'
      AND proof->>'consumer_abi'='2' AND proof->>'consumer_profile'='typed'
      AND proof->'consumer_finalized'='false'::jsonb
      AND proof->>'invoker_oid'=session_user::regrole::oid::text
      AND EXISTS (
        SELECT FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles seat ON (seat.oid,seat.rolname)=(e.role_oid,e.role_name)
        WHERE e.singleton AND (e.runtime_oid,e.runtime_name)=(session_user::regrole::oid,session_user)
          AND e.role_oid<>e.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
          AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid)
      ) THEN
        RETURN proof;
    END IF;
    RETURN NULL;
END;
$participant$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_storage_v1(p_create boolean) RETURNS oid
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $storage$
DECLARE storage oid; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    storage:=to_regclass('pg_temp.kaname_unregister_role_receipts');
    IF storage IS NULL AND p_create THEN
        CREATE TEMP TABLE pg_temp.kaname_unregister_role_receipts (
            object_type text NOT NULL,
            object_id text NOT NULL,
            nonce uuid NOT NULL,
            transaction_id xid8 NOT NULL,
            ordinal integer NOT NULL CHECK (ordinal BETWEEN 1 AND 100000),
            deleted jsonb,
            PRIMARY KEY (object_type,object_id)
        ) ON COMMIT DELETE ROWS;
        storage:='pg_temp.kaname_unregister_role_receipts'::regclass;
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
            CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid=storage AND a.grantee<>c.relowner LOOP
            EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_unregister_role_receipts FROM %s',
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END IF;
    IF storage IS NOT NULL AND NOT EXISTS (
        SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
          AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) a
            WHERE col.attrelid=c.oid AND a.grantee<>c.relowner)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid,i.inhparent))
    ) THEN
        RAISE EXCEPTION 'untrusted Gen1 registration withdrawal storage' USING ERRCODE='42501';
    END IF;
    RETURN storage;
END;
$storage$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Keep the physical registration key, version, and scope. A key inserted,
-- moved, or replaced in this transaction has no withdrawal receipt. A stale
-- DELETE affects zero rows and never reaches this trigger.
CREATE FUNCTION kaname._authority_unregister_role_observe_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $observe$
DECLARE proof jsonb; n integer; tx_id xid8; tx_nonce uuid; key_type text; key_id text; image jsonb;
BEGIN
    IF TG_RELID<>'kaname.resource_mirror'::regclass OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'Gen1 withdrawal requires a physical mirror row' USING ERRCODE='42501';
    END IF;
    proof:=kaname._authority_unregister_role_participant_v1();
    IF proof IS NULL THEN RETURN NULL; END IF;
    IF TG_OP='DELETE' THEN
        key_type:=OLD.object_type;
        key_id:=OLD.object_id;
        image:=jsonb_build_object('object_type',key_type,'object_id',key_id,'source_version',OLD.source_version,
            'parent_project_id',OLD.parent_project_id,'parent_account_id',OLD.parent_account_id,
            'xmin',OLD.xmin::text,'ctid',OLD.ctid::text);
    ELSE
        key_type:=NEW.object_type;
        key_id:=NEW.object_id;
        IF TG_OP='UPDATE' AND (OLD.object_type,OLD.object_id,OLD.source_version,OLD.parent_account_id,OLD.parent_project_id)
          IS NOT DISTINCT FROM (NEW.object_type,NEW.object_id,NEW.source_version,NEW.parent_account_id,NEW.parent_project_id) THEN
            RETURN NULL;
        END IF;
    END IF;
    IF octet_length(key_type)+octet_length(key_id)>4096 OR octet_length(image::text)>16384 THEN
        RAISE EXCEPTION 'Gen1 withdrawal coordinate overbound' USING ERRCODE='54000';
    END IF;
    tx_id:=(proof->>'transaction_id')::xid8;
    tx_nonce:=(proof->>'nonce')::uuid;
    PERFORM kaname._authority_unregister_role_storage_v1(true);
    -- Mirror keys are nonempty. Reserve the empty key for the transaction budget.
    INSERT INTO pg_temp.kaname_unregister_role_receipts AS r (object_type,object_id,nonce,transaction_id,ordinal)
        VALUES ('','',tx_nonce,tx_id,1)
        ON CONFLICT (object_type,object_id) DO UPDATE SET ordinal=r.ordinal+1
        WHERE r.nonce=tx_nonce AND r.transaction_id=tx_id AND r.ordinal<100000
        RETURNING r.ordinal INTO n;
    IF NOT FOUND THEN RAISE EXCEPTION 'Gen1 withdrawal observation budget exceeded' USING ERRCODE='54000'; END IF;
    INSERT INTO pg_temp.kaname_unregister_role_receipts (object_type,object_id,nonce,transaction_id,ordinal,deleted)
        VALUES (key_type,key_id,tx_nonce,tx_id,n,image)
        ON CONFLICT (object_type,object_id) DO UPDATE SET deleted=NULL;
    RETURN NULL;
END;
$observe$;
-- +goose StatementEnd

CREATE TRIGGER resource_mirror_000_gen1_role_withdrawal
    AFTER INSERT OR UPDATE OF object_type,object_id,source_version,parent_account_id,parent_project_id OR DELETE ON kaname.resource_mirror
    FOR EACH ROW EXECUTE FUNCTION kaname._authority_unregister_role_observe_v1();
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER resource_mirror_000_gen1_role_withdrawal;

-- +goose StatementBegin
-- Owner-only compiler for a future exact writer. Read the role and installed
-- catalog on this transaction. The role anchor and the physical source scope
-- are carried in the result, and no field except rules, permissions and the
-- usual withdrawal timestamp can change on the role row.
CREATE FUNCTION kaname._authority_unregister_role_candidate_v1(p_type text,p_object text,p_role text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $candidate$
DECLARE proof jsonb; source jsonb; old_role jsonb; new_role jsonb; transformed jsonb;
    split_before jsonb; split_after jsonb; projected_before jsonb; projected_after jsonb;
    handoff record; catalog jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname._authority_unregister_role_participant_v1();
    IF proof IS NULL OR kaname._authority_unregister_role_storage_v1(false) IS NULL
      OR coalesce(p_type,'')='' OR coalesce(p_object,'')='' OR coalesce(p_role,'')=''
      OR octet_length(p_type)+octet_length(p_object)>4096 OR octet_length(p_role)>4096 THEN
        RAISE EXCEPTION 'Gen1 role withdrawal lacks a physical receipt' USING ERRCODE='42501';
    END IF;
    SELECT r.deleted INTO source FROM ONLY pg_temp.kaname_unregister_role_receipts r
        WHERE (r.object_type,r.object_id,r.nonce,r.transaction_id)=
          (p_type,p_object,(proof->>'nonce')::uuid,(proof->>'transaction_id')::xid8);
    IF source IS NULL OR EXISTS(SELECT FROM ONLY kaname.resource_mirror m WHERE (m.object_type,m.object_id)=(p_type,p_object)) THEN
        RAISE EXCEPTION 'Gen1 role withdrawal lacks a physical receipt' USING ERRCODE='42501';
    END IF;
    SELECT to_jsonb(r) INTO old_role FROM ONLY kaname.roles r WHERE r.id=p_role FOR UPDATE OF r NOWAIT;
    IF old_role IS NULL OR NOT EXISTS (
        SELECT FROM ONLY kaname.role_rule_selectors s WHERE s.role_id=p_role
          AND s.resource_names @> ARRAY[p_object] AND p_type=ANY(s.object_types)
    ) THEN
        RAISE EXCEPTION 'Gen1 role withdrawal key is outside the role selector' USING ERRCODE='42501';
    END IF;
    transformed:=kaname._authority_resource_withdrawal_rules_v2(old_role->'rules',p_type,p_object);
    IF transformed->'changed' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION 'Gen1 role withdrawal rules do not name the key' USING ERRCODE='42501';
    END IF;
    SELECT b.catalog_json,b.catalog_id INTO handoff FROM ONLY kaname.authority_bundle_handoff b
      WHERE b.singleton AND (b.model_id,b.catalog_id,b.projector_version)=
        (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') FOR SHARE OF b NOWAIT;
    IF NOT FOUND OR octet_length(handoff.catalog_json) NOT BETWEEN 1 AND 8388608
      OR encode(sha256(handoff.catalog_json),'hex') IS DISTINCT FROM handoff.catalog_id THEN
        RAISE EXCEPTION 'Gen1 role withdrawal catalog changed' USING ERRCODE='40001';
    END IF;
    split_before:=kaname._authority_resource_withdrawal_split_v2(old_role->'rules');
    split_after:=kaname._authority_resource_withdrawal_split_v2(transformed->'rules');
    catalog:=convert_from(handoff.catalog_json,'UTF8')::jsonb;
    projected_before:=kaname._authority_resource_withdrawal_role_projection_v2(old_role,old_role->'rules',split_before->'ordinary',catalog);
    projected_after:=kaname._authority_resource_withdrawal_role_projection_v2(old_role,transformed->'rules',split_after->'ordinary',catalog);
    IF NOT coalesce((projected_after->'permissions') <@ (old_role->'permissions'),false) THEN
        RAISE EXCEPTION 'Gen1 role withdrawal materializes a new permission' USING ERRCODE='42501';
    END IF;
    IF jsonb_array_length(projected_before->'selectors')::bigint*jsonb_array_length(projected_after->'selectors')>1000000 THEN
        RAISE EXCEPTION 'Gen1 role withdrawal selector comparison overbound' USING ERRCODE='54000';
    END IF;
    -- Both sides use the same catalog and physical role scope. Splitting a
    -- multi-type or nested rule can change its fingerprints, but cannot add
    -- a type, name, verb, grant, or broaden its own or container predicate.
    -- The old indexed selector must still carry the surviving grants.
    IF EXISTS (
        SELECT FROM jsonb_array_elements(projected_after->'selectors') n(v)
        WHERE jsonb_typeof(n.v->'ObjectTypes')='array' AND n.v->'ObjectTypes'<>'[]'::jsonb
          AND NOT EXISTS (
            SELECT FROM jsonb_array_elements(projected_before->'selectors') o(v)
            JOIN ONLY kaname.role_rule_selectors s ON s.role_id=p_role AND s.rule_fp=o.v->>'RuleFP' AND s.live
            WHERE jsonb_typeof(o.v->'ObjectTypes')='array'
              AND n.v-ARRAY['RuleFP','ObjectTypes','ResourceNames','Container','Grants']
                =o.v-ARRAY['RuleFP','ObjectTypes','ResourceNames','Container','Grants']
              AND (o.v->'ObjectTypes') @> (n.v->'ObjectTypes') AND to_jsonb(s.object_types) @> (n.v->'ObjectTypes')
              AND coalesce(nullif(o.v->'ResourceNames','null'::jsonb),'[]') @> coalesce(nullif(n.v->'ResourceNames','null'::jsonb),'[]')
              AND coalesce(nullif(o.v->'Container','null'::jsonb),'{}')-ARRAY['OwnerFP','ResourceNames']
                =coalesce(nullif(n.v->'Container','null'::jsonb),'{}')-ARRAY['OwnerFP','ResourceNames']
              AND coalesce(nullif(o.v#>'{Container,ResourceNames}','null'::jsonb),'[]')
                @> coalesce(nullif(n.v#>'{Container,ResourceNames}','null'::jsonb),'[]')
              AND (o.v->'Grants') @> (n.v->'Grants') AND coalesce(s.verbs_by_type,'{}') @> (n.v->'Grants')
          )
    ) THEN
        RAISE EXCEPTION 'Gen1 role withdrawal selector coverage changed' USING ERRCODE='42501';
    END IF;
    new_role:=old_role||jsonb_build_object('rules',transformed->'rules','permissions',projected_after->'permissions',
        'updated_at',transaction_timestamp());
    RETURN jsonb_build_object('source',source,'old',old_role,'new',new_role,'projection',projected_after-'work',
        'removed',transformed->'removed','before_capabilities',split_before->'capabilities','after_capabilities',split_after->'capabilities');
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Gen1 role withdrawal source is busy' USING ERRCODE='40001';
END;
$candidate$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record; expected record;
BEGIN
    -- Share the installed FULL transform and both projection helpers by
    -- exact identity. Leave FULL's functions and callers in place.
    FOR expected IN SELECT * FROM (VALUES
      ('kaname._authority_resource_withdrawal_rules_v2(jsonb,text,text)'::regprocedure,'7bf6058618cf10048a6cb7671342c222e6dd24ff4825d6743990dd2a8c50e29c'),
      ('kaname._authority_resource_without_name_v2(jsonb,text,text,text,boolean,boolean)'::regprocedure,'d97ead12d3586dac0380d636ddfeb73100ddcf5310211834371babd3f3d0468a'),
      ('kaname._authority_resource_withdrawal_split_v2(jsonb)'::regprocedure,'27da9c2fbe328e2cd4013f991dc62e7ee75ee1031a5bd5e42dd86bcd1fac7282'),
      ('kaname._authority_resource_withdrawal_role_projection_v2(jsonb,jsonb,jsonb,jsonb)'::regprocedure,'642058e050b38a067db51d6bbc15717c8dbbc5ded5703b341da439d95d53e86e')
    ) f(signature,digest) LOOP
        IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=expected.signature
          AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='i'
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=expected.digest) THEN
            RAISE EXCEPTION 'Gen1 role withdrawal compiler identity changed' USING ERRCODE='55000';
        END IF;
    END LOOP;
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_unregister_role_participant_v1()'::regprocedure,
        'kaname._authority_unregister_role_storage_v1(boolean)'::regprocedure,
        'kaname._authority_unregister_role_observe_v1()'::regprocedure,
        'kaname._authority_unregister_role_candidate_v1(text,text,text)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
DROP TRIGGER resource_mirror_000_gen1_role_withdrawal ON kaname.resource_mirror;
DROP FUNCTION kaname._authority_unregister_role_candidate_v1(text,text,text);
DROP FUNCTION kaname._authority_unregister_role_observe_v1();
DROP FUNCTION kaname._authority_unregister_role_storage_v1(boolean);
DROP FUNCTION kaname._authority_unregister_role_participant_v1();
