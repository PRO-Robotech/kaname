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
        ('_authority_crud_storage_v3()','8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748','62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a',
         jsonb_build_array(jsonb_build_array($old$9be92689be1bda5db54c954b756f88eccef63d5fdb73de2a9d121c0629b15e86$old$,$new$19a64f79c7e0c7ba2781ca2bcc78b62ba550db5a68f35a1062d3037de81959b6$new$))),
        ('_authority_full_contract_storage_v3()','4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1','72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0',
         jsonb_build_array(jsonb_build_array($old$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$old$,$new$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','c4759944f4ead8f158486f4a04c528ac80c270d4facd87a67abfee069d79e0c7','8079ed3646f68d02bbba35de6e3e2820d678f595a08412e7ef44aaab448dfbb3',
         jsonb_build_array(jsonb_build_array($old$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$old$,$new$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$new$),
            jsonb_build_array($old$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$old$,$new$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140','59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9',
         jsonb_build_array(jsonb_build_array($old$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$old$,$new$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$new$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','f26263dc1dfcd61944f33904dafa4b7d7cea85a9dd09dbeb525c5370296f0122','1890272d064d2d78bc4a9cdb5dfd557fa2fc07d40862352e77a9d072ffe9595c',
         jsonb_build_array(jsonb_build_array($old$2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140$old$,$new$59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9$new$)))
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1890272d064d2d78bc4a9cdb5dfd557fa2fc07d40862352e77a9d072ffe9595c','f26263dc1dfcd61944f33904dafa4b7d7cea85a9dd09dbeb525c5370296f0122',
         jsonb_build_array(jsonb_build_array($old$59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9$old$,$new$2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140$new$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9','2ee2ce25079764e4b4a7e683ad72552d3d0688a673b665a046a1d459368d3140',
         jsonb_build_array(jsonb_build_array($old$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$old$,$new$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$new$))),
        ('authority_metadata_service_account_access_label_ready_v1()','8079ed3646f68d02bbba35de6e3e2820d678f595a08412e7ef44aaab448dfbb3','c4759944f4ead8f158486f4a04c528ac80c270d4facd87a67abfee069d79e0c7',
         jsonb_build_array(jsonb_build_array($old$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$old$,$new$4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1$new$),
            jsonb_build_array($old$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$old$,$new$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$new$))),
        ('_authority_full_contract_storage_v3()','72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0','4d918c7a4d47185f6506ec767beef27e197d051de2ee2efcbeba996b067b39f1',
         jsonb_build_array(jsonb_build_array($old$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$old$,$new$8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748$new$))),
        ('_authority_crud_storage_v3()','62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a','8c8dc95e71121875d4fc65a2986998e256e2c507273d6c8d3959ad7a0d49e748',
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
