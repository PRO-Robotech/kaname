-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- See docs/engineering/acceptance/grant-authority-matches-the-whole-effect.md (§8.3).
-- The UTC creation time is below 20261203100000, so the version follows that migration by one second.
-- A GLOBAL user metadata decision has no owner refs. Service-account creation
-- has one account owner. Their existing FULL executor grants admit the
-- reservation before the unchanged source comparisons and decision clock.
-- Each replacement retains the function OID and its existing privileges.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $resource_reservation$
DECLARE
    migrating_up constant boolean := true;
    patch record;
    pair jsonb;
    target regprocedure;
    original text;
    updated text;
    needle text;
    replacement text;
    definition text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource reservation predecessor closure differs' USING ERRCODE='55000';
    END IF;
    FOR patch IN SELECT * FROM (VALUES
        (1, '_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)',
         'b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca',
         '0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ OR NOT coalesce((p_kind='binding' AND p_purpose='decision') OR (p_kind IN ('identity','delegation') AND p_purpose='participant'),false)$part$, $part$ OR NOT coalesce((p_kind='binding' AND p_purpose='decision')
      OR (p_kind IN ('identity','delegation') AND p_purpose='participant')
      OR (p_kind='resource' AND p_purpose='decision' AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))),false)$part$))),
        (2, '_authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)',
         '7109bc396aeecee56a015a868826ebcf88bc15a050fceacf033b73971ff50aca',
         'a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ at_time:=kaname._authority_protocol_enter_contract_v3(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);$part$, $part$ -- The authorized user metadata and service-account creation seats already
 -- have this FULL entry. A held root selects the reserved protocol only for
 -- their exact resource decision shapes and direct owner-issued writer grants.
 IF p_contract=2 AND p_consumer='full' AND p_kind='resource' AND p_purpose='decision'
  AND p_mode='global' AND p_accounts=ARRAY[]::text[]
  AND current_setting('transaction_isolation')='read committed'
  AND current_setting('transaction_read_only')='off'
  AND pg_current_xact_id_if_assigned() IS NULL
  AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))
  AND (SELECT count(*)=1 AND bool_and((l.locktype='advisory'
        AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
        AND l.classid=1262569283::oid AND l.objid=0::oid AND l.objsubid=2 AND l.mode='ExclusiveLock' AND l.granted) IS TRUE)
       FROM pg_catalog.pg_locks l
       WHERE l.pid=pg_backend_pid() AND (l.locktype='advisory' OR (l.locktype='relation' AND l.mode<>'AccessShareLock'))) IS TRUE
  AND EXISTS(SELECT FROM kaname.authority_writer_contract c, kaname.authority_writer_protocol w, kaname.authority_semantic_identity a
       WHERE c.singleton AND w.singleton AND a.singleton AND c.required_contract=2 AND c.staged_contract=2
         AND w.enforcement='strict' AND a.phase='active' AND w.protocol_version=1 AND a.protocol_version=1
         AND a.model_id=p_model AND a.catalog_id=p_catalog AND a.projector_version=p_projector)
  AND (SELECT count(DISTINCT f.oid)=2
       FROM pg_catalog.pg_proc f
       CROSS JOIN LATERAL pg_catalog.aclexplode(f.proacl) acl
       JOIN pg_catalog.pg_roles seat ON seat.oid=acl.grantee
       WHERE seat.rolname=coalesce(nullif(current_setting('role'),'none'),session_user)
         AND f.proowner=owner_oid AND f.prokind='f' AND f.prosecdef
         AND acl.grantor=owner_oid AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
         AND f.oid=ANY(CASE WHEN p_refs='[]'::jsonb THEN ARRAY[
             'kaname.authority_metadata_user_prepare_v1(text,text,text,jsonb,jsonb,jsonb,text,text,jsonb,integer,integer,integer)'::regprocedure,
             'kaname.authority_metadata_user_apply_v1(text,uuid,timestamptz,integer,integer,integer)'::regprocedure]
           ELSE ARRAY[
             'kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
             'kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure] END)) THEN
  at_time:=kaname._authority_policy_reserved_protocol_v1(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);
 ELSE
  at_time:=kaname._authority_protocol_enter_contract_v3(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);
 END IF;$part$))),
        (3, '_authority_crud_storage_v3()',
         'c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f',
         '11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca$part$, $part$0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980$part$))),
        (4, '_authority_full_contract_storage_v3()',
         '09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92',
         'a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$, $part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$),
           pg_catalog.jsonb_build_array($part$7109bc396aeecee56a015a868826ebcf88bc15a050fceacf033b73971ff50aca$part$, $part$a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6$part$))),
        (5, 'authority_metadata_service_account_access_label_ready_v1()',
         '7618692cea23c112a0234db43fe7de082ebcd724ede2607206008ad8debf0f98',
         '10dbd7d501801d0452e8b41c119ee84a95a24a414762739aad7fd10987283b6a',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$, $part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$),
           pg_catalog.jsonb_build_array($part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$, $part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$))),
        (6, '_authority_metadata_user_exports_v1(oid,boolean)',
         '7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce',
         '3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$, $part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$))),
        (7, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0dbb5a83230a1192206cda3662c8b6cbeb242237b7715262e96542fa0db562e9',
         'dd20c67e13aa76f3dfadc4b1259104c12d871dfda385a9d443d0da33fcffe029',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce$part$, $part$3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de$part$)))
    ) AS changes(step, signature, before_sha, after_sha, substitutions)
    ORDER BY CASE WHEN migrating_up THEN step ELSE -step END
    LOOP
        target := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'resource reservation predecessor differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        updated := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.substitutions)
                    WITH ORDINALITY AS e(value, position)
                    ORDER BY CASE WHEN migrating_up THEN position ELSE -position END
        LOOP
            needle := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            replacement := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(updated)-pg_catalog.length(pg_catalog.replace(updated,needle,'')) <> pg_catalog.length(needle) THEN
                RAISE EXCEPTION 'resource reservation pin substitution differs for %', patch.signature USING ERRCODE='55000';
            END IF;
            updated := pg_catalog.replace(updated,needle,replacement);
        END LOOP;
        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM expected_sha
        OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,original,'')) <> pg_catalog.length(original) THEN
            RAISE EXCEPTION 'resource reservation replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,original,updated);
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource reservation storage closure differs' USING ERRCODE='55000';
    END IF;
END;
$resource_reservation$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $resource_reservation$
DECLARE
    migrating_up constant boolean := false;
    patch record;
    pair jsonb;
    target regprocedure;
    original text;
    updated text;
    needle text;
    replacement text;
    definition text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource reservation predecessor closure differs' USING ERRCODE='55000';
    END IF;
    FOR patch IN SELECT * FROM (VALUES
        (1, '_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)',
         'b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca',
         '0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ OR NOT coalesce((p_kind='binding' AND p_purpose='decision') OR (p_kind IN ('identity','delegation') AND p_purpose='participant'),false)$part$, $part$ OR NOT coalesce((p_kind='binding' AND p_purpose='decision')
      OR (p_kind IN ('identity','delegation') AND p_purpose='participant')
      OR (p_kind='resource' AND p_purpose='decision' AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))),false)$part$))),
        (2, '_authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)',
         '7109bc396aeecee56a015a868826ebcf88bc15a050fceacf033b73971ff50aca',
         'a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ at_time:=kaname._authority_protocol_enter_contract_v3(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);$part$, $part$ -- The authorized user metadata and service-account creation seats already
 -- have this FULL entry. A held root selects the reserved protocol only for
 -- their exact resource decision shapes and direct owner-issued writer grants.
 IF p_contract=2 AND p_consumer='full' AND p_kind='resource' AND p_purpose='decision'
  AND p_mode='global' AND p_accounts=ARRAY[]::text[]
  AND current_setting('transaction_isolation')='read committed'
  AND current_setting('transaction_read_only')='off'
  AND pg_current_xact_id_if_assigned() IS NULL
  AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))
  AND (SELECT count(*)=1 AND bool_and((l.locktype='advisory'
        AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
        AND l.classid=1262569283::oid AND l.objid=0::oid AND l.objsubid=2 AND l.mode='ExclusiveLock' AND l.granted) IS TRUE)
       FROM pg_catalog.pg_locks l
       WHERE l.pid=pg_backend_pid() AND (l.locktype='advisory' OR (l.locktype='relation' AND l.mode<>'AccessShareLock'))) IS TRUE
  AND EXISTS(SELECT FROM kaname.authority_writer_contract c, kaname.authority_writer_protocol w, kaname.authority_semantic_identity a
       WHERE c.singleton AND w.singleton AND a.singleton AND c.required_contract=2 AND c.staged_contract=2
         AND w.enforcement='strict' AND a.phase='active' AND w.protocol_version=1 AND a.protocol_version=1
         AND a.model_id=p_model AND a.catalog_id=p_catalog AND a.projector_version=p_projector)
  AND (SELECT count(DISTINCT f.oid)=2
       FROM pg_catalog.pg_proc f
       CROSS JOIN LATERAL pg_catalog.aclexplode(f.proacl) acl
       JOIN pg_catalog.pg_roles seat ON seat.oid=acl.grantee
       WHERE seat.rolname=coalesce(nullif(current_setting('role'),'none'),session_user)
         AND f.proowner=owner_oid AND f.prokind='f' AND f.prosecdef
         AND acl.grantor=owner_oid AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
         AND f.oid=ANY(CASE WHEN p_refs='[]'::jsonb THEN ARRAY[
             'kaname.authority_metadata_user_prepare_v1(text,text,text,jsonb,jsonb,jsonb,text,text,jsonb,integer,integer,integer)'::regprocedure,
             'kaname.authority_metadata_user_apply_v1(text,uuid,timestamptz,integer,integer,integer)'::regprocedure]
           ELSE ARRAY[
             'kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
             'kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure] END)) THEN
  at_time:=kaname._authority_policy_reserved_protocol_v1(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);
 ELSE
  at_time:=kaname._authority_protocol_enter_contract_v3(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);
 END IF;$part$))),
        (3, '_authority_crud_storage_v3()',
         'c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f',
         '11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca$part$, $part$0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980$part$))),
        (4, '_authority_full_contract_storage_v3()',
         '09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92',
         'a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$, $part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$),
           pg_catalog.jsonb_build_array($part$7109bc396aeecee56a015a868826ebcf88bc15a050fceacf033b73971ff50aca$part$, $part$a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6$part$))),
        (5, 'authority_metadata_service_account_access_label_ready_v1()',
         '7618692cea23c112a0234db43fe7de082ebcd724ede2607206008ad8debf0f98',
         '10dbd7d501801d0452e8b41c119ee84a95a24a414762739aad7fd10987283b6a',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$, $part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$),
           pg_catalog.jsonb_build_array($part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$, $part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$))),
        (6, '_authority_metadata_user_exports_v1(oid,boolean)',
         '7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce',
         '3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$, $part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$))),
        (7, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0dbb5a83230a1192206cda3662c8b6cbeb242237b7715262e96542fa0db562e9',
         'dd20c67e13aa76f3dfadc4b1259104c12d871dfda385a9d443d0da33fcffe029',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce$part$, $part$3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de$part$)))
    ) AS changes(step, signature, before_sha, after_sha, substitutions)
    ORDER BY CASE WHEN migrating_up THEN step ELSE -step END
    LOOP
        target := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'resource reservation predecessor differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        updated := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.substitutions)
                    WITH ORDINALITY AS e(value, position)
                    ORDER BY CASE WHEN migrating_up THEN position ELSE -position END
        LOOP
            needle := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            replacement := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(updated)-pg_catalog.length(pg_catalog.replace(updated,needle,'')) <> pg_catalog.length(needle) THEN
                RAISE EXCEPTION 'resource reservation pin substitution differs for %', patch.signature USING ERRCODE='55000';
            END IF;
            updated := pg_catalog.replace(updated,needle,replacement);
        END LOOP;
        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM expected_sha
        OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,original,'')) <> pg_catalog.length(original) THEN
            RAISE EXCEPTION 'resource reservation replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,original,updated);
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource reservation storage closure differs' USING ERRCODE='55000';
    END IF;
END;
$resource_reservation$;
-- +goose StatementEnd
