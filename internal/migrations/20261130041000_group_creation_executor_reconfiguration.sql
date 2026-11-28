-- Group.Create enrollment survives until its owner explicitly deactivates it.
-- The finite role grant calls its private revoke before resetting existing ACL.
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $group_privileges$
DECLARE
    item record; fn regprocedure; edit jsonb;
    before_body text; after_body text; definition text;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation requires an intact authority program' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_role_actor_revoke_grants_v1(oid)','9be92689be1bda5db54c954b756f88eccef63d5fdb73de2a9d121c0629b15e86','19a64f79c7e0c7ba2781ca2bcc78b62ba550db5a68f35a1062d3037de81959b6',
         jsonb_build_array(jsonb_build_array($old$ SELECT rolname INTO role_name FROM pg_catalog.pg_roles WHERE oid=p_role;$old$,$new$ IF EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor e WHERE e.executor_oid=p_role) THEN
  RAISE EXCEPTION 'deactivate group creation before changing its executor privileges' USING ERRCODE='55000';
 END IF;
 SELECT rolname INTO role_name FROM pg_catalog.pg_roles WHERE oid=p_role;$new$))),
        ('_authority_crud_storage_v3()','ff3811d8285879811b6fe67c7e705f0ed320d3b4651f76db0915a996f8d50682','da591e94c64604e4dff4bbaef06f5728ed24d9c0a884b95dbe26ae4f267bd303',
         jsonb_build_array(jsonb_build_array($old$9be92689be1bda5db54c954b756f88eccef63d5fdb73de2a9d121c0629b15e86$old$,$new$19a64f79c7e0c7ba2781ca2bcc78b62ba550db5a68f35a1062d3037de81959b6$new$))),
        ('_authority_full_contract_storage_v3()','884c3da9df1dca54a7505c2d5252bbe51ca1a8d4cb3c775d9e77a959006026ff','f8efe8e44d4c072488133c1fe81d55d9d3677bcc729fea48848f26bf3843a776',
         jsonb_build_array(jsonb_build_array($old$ff3811d8285879811b6fe67c7e705f0ed320d3b4651f76db0915a996f8d50682$old$,$new$da591e94c64604e4dff4bbaef06f5728ed24d9c0a884b95dbe26ae4f267bd303$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','0068e2406f7b353b4959420a8f5a0e78d91dc3b756e3c0be9ec34c33143a80ba','5f844d0f4f3a936eea1c5c29410289103e290969423051a7173a019c36dddec2',
         jsonb_build_array(jsonb_build_array($old$ff3811d8285879811b6fe67c7e705f0ed320d3b4651f76db0915a996f8d50682$old$,$new$da591e94c64604e4dff4bbaef06f5728ed24d9c0a884b95dbe26ae4f267bd303$new$),
            jsonb_build_array($old$884c3da9df1dca54a7505c2d5252bbe51ca1a8d4cb3c775d9e77a959006026ff$old$,$new$f8efe8e44d4c072488133c1fe81d55d9d3677bcc729fea48848f26bf3843a776$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','1f96a483fa8f9596fc2909f58e872ff7d31bbfbb76c5ae29e6fa372f89a42c09','e2e16efac02627fc6b1a82fe2b81de73aecdf6464ec30221fe87a2c091d73f1e',
         jsonb_build_array(jsonb_build_array($old$884c3da9df1dca54a7505c2d5252bbe51ca1a8d4cb3c775d9e77a959006026ff$old$,$new$f8efe8e44d4c072488133c1fe81d55d9d3677bcc729fea48848f26bf3843a776$new$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','f257158ded3e7b6d2d060ab3aa29e2387c3bfabf9e335ab39a0eae467f56a5dd','3c42efe61bab5d8d9469daa4399cdb0ec65604a38f12bfbbe35ae78d267b3d55',
         jsonb_build_array(jsonb_build_array($old$1f96a483fa8f9596fc2909f58e872ff7d31bbfbb76c5ae29e6fa372f89a42c09$old$,$new$e2e16efac02627fc6b1a82fe2b81de73aecdf6464ec30221fe87a2c091d73f1e$new$)))
    ) AS changes(signature,old_hash,new_hash,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
            WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.old_hash THEN
            RAISE EXCEPTION 'unexpected prior body for %',fn USING ERRCODE='55000';
        END IF;
        after_body:=before_body;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            after_body:=replace(after_body,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'incorrect group privilege replacement for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,before_body,after_body);
        IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'incorrect installed group privilege body for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation authority program changed unexpectedly' USING ERRCODE='55000';
    END IF;
END;
$group_privileges$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $group_privileges$
DECLARE
    item record; fn regprocedure; edit jsonb;
    before_body text; after_body text; definition text;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    IF EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor) THEN
        RAISE EXCEPTION 'deactivate group creation before removing its executor privilege guard' USING ERRCODE='55000';
    END IF;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation requires an intact authority program' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','3c42efe61bab5d8d9469daa4399cdb0ec65604a38f12bfbbe35ae78d267b3d55','f257158ded3e7b6d2d060ab3aa29e2387c3bfabf9e335ab39a0eae467f56a5dd',
         jsonb_build_array(jsonb_build_array($old$e2e16efac02627fc6b1a82fe2b81de73aecdf6464ec30221fe87a2c091d73f1e$old$,$new$1f96a483fa8f9596fc2909f58e872ff7d31bbfbb76c5ae29e6fa372f89a42c09$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','e2e16efac02627fc6b1a82fe2b81de73aecdf6464ec30221fe87a2c091d73f1e','1f96a483fa8f9596fc2909f58e872ff7d31bbfbb76c5ae29e6fa372f89a42c09',
         jsonb_build_array(jsonb_build_array($old$f8efe8e44d4c072488133c1fe81d55d9d3677bcc729fea48848f26bf3843a776$old$,$new$884c3da9df1dca54a7505c2d5252bbe51ca1a8d4cb3c775d9e77a959006026ff$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','5f844d0f4f3a936eea1c5c29410289103e290969423051a7173a019c36dddec2','0068e2406f7b353b4959420a8f5a0e78d91dc3b756e3c0be9ec34c33143a80ba',
         jsonb_build_array(jsonb_build_array($old$f8efe8e44d4c072488133c1fe81d55d9d3677bcc729fea48848f26bf3843a776$old$,$new$884c3da9df1dca54a7505c2d5252bbe51ca1a8d4cb3c775d9e77a959006026ff$new$),
            jsonb_build_array($old$da591e94c64604e4dff4bbaef06f5728ed24d9c0a884b95dbe26ae4f267bd303$old$,$new$ff3811d8285879811b6fe67c7e705f0ed320d3b4651f76db0915a996f8d50682$new$))),
        ('_authority_full_contract_storage_v3()','f8efe8e44d4c072488133c1fe81d55d9d3677bcc729fea48848f26bf3843a776','884c3da9df1dca54a7505c2d5252bbe51ca1a8d4cb3c775d9e77a959006026ff',
         jsonb_build_array(jsonb_build_array($old$da591e94c64604e4dff4bbaef06f5728ed24d9c0a884b95dbe26ae4f267bd303$old$,$new$ff3811d8285879811b6fe67c7e705f0ed320d3b4651f76db0915a996f8d50682$new$))),
        ('_authority_crud_storage_v3()','da591e94c64604e4dff4bbaef06f5728ed24d9c0a884b95dbe26ae4f267bd303','ff3811d8285879811b6fe67c7e705f0ed320d3b4651f76db0915a996f8d50682',
         jsonb_build_array(jsonb_build_array($old$19a64f79c7e0c7ba2781ca2bcc78b62ba550db5a68f35a1062d3037de81959b6$old$,$new$9be92689be1bda5db54c954b756f88eccef63d5fdb73de2a9d121c0629b15e86$new$))),
        ('_authority_role_actor_revoke_grants_v1(oid)','19a64f79c7e0c7ba2781ca2bcc78b62ba550db5a68f35a1062d3037de81959b6','9be92689be1bda5db54c954b756f88eccef63d5fdb73de2a9d121c0629b15e86',
         jsonb_build_array(jsonb_build_array($old$ IF EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor e WHERE e.executor_oid=p_role) THEN
  RAISE EXCEPTION 'deactivate group creation before changing its executor privileges' USING ERRCODE='55000';
 END IF;
 SELECT rolname INTO role_name FROM pg_catalog.pg_roles WHERE oid=p_role;$old$,$new$ SELECT rolname INTO role_name FROM pg_catalog.pg_roles WHERE oid=p_role;$new$)))
    ) AS changes(signature,old_hash,new_hash,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
            WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.old_hash THEN
            RAISE EXCEPTION 'unexpected prior body for %',fn USING ERRCODE='55000';
        END IF;
        after_body:=before_body;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            after_body:=replace(after_body,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'incorrect group privilege replacement for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,before_body,after_body);
        IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'incorrect installed group privilege body for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation authority program changed unexpectedly' USING ERRCODE='55000';
    END IF;
END;
$group_privileges$;
-- +goose StatementEnd
