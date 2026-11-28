-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
-- Restore the incumbent Gen1 runtime's read-only marker grants after its baseline refresh.
CREATE FUNCTION kaname._authority_gen1_creation_refresh_acl_v1(p_runtime oid,p_saved oid[],p_revoke boolean) RETURNS oid[]
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $refresh$
DECLARE pair kaname.authority_role_actor_login%ROWTYPE; marker regclass; markers oid[]; runtime_name name;
    root oid:=current_user::regrole;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF NOT p_revoke AND (NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
        WHERE c.singleton AND c.required_contract=1 AND c.staged_contract=1)
       OR NOT EXISTS(SELECT FROM kaname.authority_protocol_read_bundle())) THEN
        RETURN ARRAY[]::oid[];
    END IF;
    -- Retirement checks the stored pair against the enrolled rows below.
    -- The outgoing executor may already be ineligible, renamed, or absent.
    SELECT p.* INTO pair FROM ONLY kaname.authority_role_actor_login p
    JOIN pg_catalog.pg_roles r ON r.oid=p.runtime_oid
    WHERE p.singleton AND p.runtime_oid=p_runtime
      AND (p_revoke OR (r.rolname=p.runtime_name
        AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
        AND EXISTS(SELECT FROM pg_catalog.pg_roles e
          WHERE (e.oid,e.rolname)=(p.role_oid,p.role_name)
            AND kaname._authority_role_actor_ordinary_login_v1(e.oid)
            AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.oid))));
    IF NOT FOUND THEN RETURN ARRAY[]::oid[];END IF;

    SELECT coalesce(array_agg(c.oid ORDER BY c.oid),ARRAY[]::oid[]) INTO markers
    FROM (VALUES
        ('kaname.authority_account_create_executor'::regclass,
         EXISTS(SELECT FROM ONLY kaname.authority_account_create_executor a WHERE a.singleton
          AND (a.runtime_oid,a.runtime_name,a.executor_oid,a.executor_name)
              =(pair.runtime_oid,pair.runtime_name,pair.role_oid,pair.role_name))),
        ('kaname.authority_project_create_executor'::regclass,
         EXISTS(SELECT FROM ONLY kaname.authority_project_create_executor p WHERE p.singleton
          AND (p.runtime_oid,p.runtime_name,p.executor_oid,p.executor_name)
              =(pair.runtime_oid,pair.runtime_name,pair.role_oid,pair.role_name))),
        ('kaname.authority_sa_create_executor'::regclass,
         EXISTS(SELECT FROM ONLY kaname.authority_sa_create_executor s WHERE s.singleton
          AND (s.runtime_oid,s.runtime_name,s.executor_oid,s.executor_name)
              =(pair.runtime_oid,pair.runtime_name,pair.role_oid,pair.role_name)))
    ) exact(relation,enrolled)
    JOIN pg_catalog.pg_class c ON c.oid=exact.relation
    WHERE exact.enrolled AND c.relowner=root AND c.relkind='r' AND c.relpersistence='p'
      AND c.relnamespace='kaname'::regnamespace
      AND CASE WHEN p_saved IS NULL OR p_revoke THEN
        EXISTS(SELECT FROM aclexplode(c.relacl) a WHERE
          (a.grantor,a.grantee,a.privilege_type,a.is_grantable)=(root,p_runtime,'SELECT',false))
      ELSE c.oid=ANY(p_saved) END;

    IF cardinality(markers)=0 THEN RETURN markers;END IF;
    PERFORM kaname.authority_protocol_require_drain();
    IF p_revoke THEN
        SELECT r.rolname INTO runtime_name FROM pg_catalog.pg_roles r WHERE r.oid=pair.runtime_oid;
        IF NOT FOUND THEN RETURN ARRAY[]::oid[];END IF;
        FOR marker IN SELECT unnest(markers)::regclass LOOP
            EXECUTE format('REVOKE SELECT ON TABLE %s FROM %I',marker,runtime_name);
        END LOOP;
    ELSIF p_saved IS NOT NULL THEN
        FOR marker IN SELECT unnest(markers)::regclass LOOP
            EXECUTE format('GRANT SELECT ON TABLE %s TO %I',marker,pair.runtime_name);
        END LOOP;
    END IF;
    RETURN markers;
END;
$refresh$;

CREATE FUNCTION kaname._authority_same_pair_exec_acl_v1(p_runtime oid,p_executor oid,p_saved oid[]) RETURNS oid[]
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $same_pair_acl$
DECLARE pair kaname.authority_role_actor_login%ROWTYPE; port regprocedure; ports oid[];
    root oid:=current_user::regrole;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT p.* INTO pair FROM ONLY kaname.authority_role_actor_login p
    JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(p.runtime_oid,p.runtime_name)
    JOIN pg_catalog.pg_roles e ON (e.oid,e.rolname)=(p.role_oid,p.role_name)
    WHERE p.singleton AND (p.runtime_oid,p.role_oid)=(p_runtime,p_executor)
      AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
      AND kaname._authority_role_actor_ordinary_login_v1(e.oid)
      AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.oid);
    IF NOT FOUND THEN RETURN ARRAY[]::oid[];END IF;

    -- These exact installer exports retain the already granted authority of
    -- this pair even while a bundle is closed. Their signed entries still
    -- require their own live phase, contract and identity before executing.
    SELECT coalesce(array_agg(p.oid ORDER BY p.oid),ARRAY[]::oid[]) INTO ports
    FROM unnest(ARRAY[
        -- Account, Personal, Project and ServiceAccount creation.
        'kaname.authority_account_create_ready_v1(oid,text)',
        'kaname.authority_account_create_capture_v1(jsonb,integer,integer,oid,text)',
        'kaname.authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)',
        'kaname.authority_account_create_prewait_v1(jsonb,integer,integer)',
        'kaname.authority_account_create_clock_v1(jsonb,integer,integer)',
        'kaname.authority_account_create_apply_v1(timestamptz)',
        'kaname.authority_personal_bootstrap_ready_v1()',
        'kaname.authority_personal_bootstrap_ticket_issue_v1(text,text)',
        'kaname.authority_project_create_gen1_ready_v1(oid,text)',
        'kaname.authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)',
        'kaname.authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)',
        'kaname.authority_sa_create_ready_v1(oid,text)',
        'kaname.authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)',
        'kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)',
        'kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)',
        -- Role and the finite metadata facades.
        'kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)',
        'kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)',
        'kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)',
        'kaname.authority_binding_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,oid,text)',
        'kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)',
        'kaname.authority_group_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,text,jsonb,oid,text)',
        'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)',
        'kaname.authority_user_gen1_metadata_ready_v1(oid,text,text,text,text)',
        'kaname.authority_user_gen1_metadata_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
        'kaname.authority_metadata_user_apply_v1(text,uuid,timestamptz,integer,integer,integer)',
        'kaname.authority_metadata_user_complete_v1(text,uuid,timestamptz,bytea)',
        'kaname.authority_metadata_user_finalize_v1(text)',
        'kaname.authority_metadata_user_prepare_v1(text,text,text,jsonb,jsonb,jsonb,text,text,jsonb,integer,integer,integer)',
        'kaname.authority_metadata_user_reserve_v1(text,timestamptz,bytea,text,text,text,text,text,jsonb,integer,integer,integer)',
        'kaname.authority_metadata_user_retention_inputs_v1(text,text,integer,integer,integer)',
        'kaname.authority_user_access_labels_operation_create_v1(text,timestamptz,text,text,bytea,text,text,text)',
        'kaname.authority_metadata_user_access_label_ready_v1()',
        -- AccessKey registration, UserToken issue and second-factor reset.
        'kaname.authority_access_key_registration_ready_v1(oid,text,text,text,text,bigint,text)',
        'kaname.authority_access_key_registration_enter_gen1_v1(text,text,text,jsonb,oid,text)',
        'kaname.authority_access_key_registration_prewait_v1(text,jsonb,text,bytea,timestamptz,timestamptz,bigint,text,oid,text,text,text,text,bigint,text)',
        'kaname.authority_access_key_registration_execute_v1(timestamptz)',
        'kaname.authority_user_token_issue_ready_v1()',
        'kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)',
        'kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)',
        'kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)',
        'kaname.authority_reset_second_factor_staged_ready_v1(oid,text,text,text,text)',
        'kaname.authority_reset_second_factor_staged_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz)',
        'kaname.authority_reset_second_factor_staged_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea)',
        'kaname.authority_reset_second_factor_full_ready_v1(oid,text,text,text,text,bigint,text)',
        'kaname.authority_reset_second_factor_full_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz,bigint,text)',
        'kaname.authority_reset_second_factor_full_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea,bigint,text)',
        -- Unblock and ServiceAccount key issue.
        'kaname.authority_user_unblock_closed_ready_v1(oid,text,text,text,text,bigint,text)',
        'kaname.authority_user_unblock_gen1_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
        'kaname.authority_user_unblock_gen1_readback_v1(text,text,text,text)',
        'kaname.authority_user_unblock_gen1_hold_v1()',
        'kaname.authority_user_unblock_gen1_reserve_v1(text)',
        'kaname.authority_user_unblock_gen1_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
        'kaname.authority_user_unblock_gen1_execute_v1(bytea)',
        'kaname.authority_user_unblock_gen1_effects_ready_v1(oid,text,text,text,text)',
        'kaname.authority_user_unblock_full_ready_v1(oid,text,text,text,text,bigint,text)',
        'kaname.authority_user_unblock_full_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text,bigint,text)',
        'kaname.authority_user_unblock_full_hold_v1()',
        'kaname.authority_user_unblock_full_readback_v1(text,text,text,text)',
        'kaname.authority_user_unblock_full_reserve_v1(text)',
        'kaname.authority_user_unblock_full_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
        'kaname.authority_user_unblock_full_execute_v1(bytea)',
        'kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)',
        'kaname.authority_sa_key_issue_enter_v1(text,text,text,text,jsonb,oid,text)',
        'kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)',
        'kaname.authority_sa_key_issue_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',
        'kaname.authority_sa_key_issue_execute_v1(timestamptz)'
    ]) allowed(signature)
    JOIN pg_catalog.pg_proc p ON p.oid=to_regprocedure(allowed.signature)
    WHERE p.proowner=root AND p.pronamespace='kaname'::regnamespace AND p.prokind='f'
      AND CASE WHEN p_saved IS NULL THEN
        EXISTS(SELECT FROM aclexplode(p.proacl) a WHERE
          (a.grantor,a.grantee,a.privilege_type,a.is_grantable)=(root,p_executor,'EXECUTE',false))
      ELSE p.oid=ANY(p_saved) END;

    IF p_saved IS NOT NULL THEN
        FOR port IN SELECT unnest(ports)::regprocedure LOOP
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',port,pair.role_name);
        END LOOP;
    END IF;
    RETURN ports;
END;
$same_pair_acl$;

DO $custody$
DECLARE recipient record;
BEGIN
    FOR recipient IN SELECT p.oid::regprocedure AS port,a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname._authority_gen1_creation_refresh_acl_v1(oid,oid[],boolean)'::regprocedure,
            'kaname._authority_same_pair_exec_acl_v1(oid,oid,oid[])'::regprocedure) AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',recipient.port,
            CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
    END LOOP;
END;
$custody$;

DO $acl_refresh_pins$
DECLARE item record; edit jsonb; fn regprocedure; original text; definition text; rewritten text; marker text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 ACL refresh predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_protocol_grant_runtime_generation1(regrole)',
         '6769af21b1bf8c88844728c159f849ca77f86a65283c467c604918c22c9eacdd',
         'b29e1cc69cb3e9b3ee249e60d05a0c5e88ec28537d162a295e8375edbd6ad916',
         $changes$[["DECLARE target record; migration_owner oid; runtime_name text; signature text;","DECLARE target record; migration_owner oid; runtime_name text; signature text; saved_markers oid[];"],[" FOR target IN SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace\n WHERE n.nspname='kaname' AND c.relkind IN ('r','p','v','m','f') AND left(c.relname,10)='authority_' LOOP\n  EXECUTE format('REVOKE ALL ON TABLE kaname.%I FROM %I',target.relname,runtime_name);\n END LOOP;"," saved_markers:=kaname._authority_gen1_creation_refresh_acl_v1(p_runtime::oid,NULL::oid[],false);\n FOR target IN SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace\n WHERE n.nspname='kaname' AND c.relkind IN ('r','p','v','m','f') AND left(c.relname,10)='authority_' LOOP\n  EXECUTE format('REVOKE ALL ON TABLE kaname.%I FROM %I',target.relname,runtime_name);\n END LOOP;\n PERFORM kaname._authority_gen1_creation_refresh_acl_v1(p_runtime::oid,saved_markers,false);"]]$changes$::jsonb),
        ('authority_role_actor_login_configure_v1(regrole,regrole)',
         'cd132bea40d552c8160a514600d81dce975b27fc503e4e0e01ad925c90f3654e',
         '1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13',
         $changes$[["DECLARE runtime_name name;role_name name;previous_oid oid;","DECLARE runtime_name name;role_name name;previous_oid oid; same_pair boolean; saved_ports oid[]; previous_runtime oid; changed boolean;"],["  DELETE FROM kaname.authority_role_actor_login WHERE singleton RETURNING role_oid INTO previous_oid;","  PERFORM kaname._authority_gen1_creation_refresh_acl_v1(\n    (SELECT runtime_oid FROM ONLY kaname.authority_role_actor_login WHERE singleton),NULL::oid[],true);\n  DELETE FROM kaname.authority_role_actor_login WHERE singleton RETURNING role_oid INTO previous_oid;"],[" SELECT p.role_oid INTO previous_oid FROM kaname.authority_role_actor_login p WHERE p.singleton FOR UPDATE;\n IF FOUND AND previous_oid<>p_role::oid THEN"," SELECT p.role_oid,p.runtime_oid,\n  (p.runtime_oid,p.runtime_name,p.role_oid,p.role_name) IS DISTINCT FROM (p_runtime::oid,runtime_name,p_role::oid,role_name)\n INTO previous_oid,previous_runtime,changed FROM kaname.authority_role_actor_login p WHERE p.singleton FOR UPDATE;\n IF changed THEN\n  PERFORM kaname._authority_gen1_creation_refresh_acl_v1(previous_runtime,NULL::oid[],true);\n END IF;\n IF previous_oid<>p_role::oid THEN"],[" PERFORM kaname.authority_role_actor_grant_v1(p_role);"," same_pair:=NOT FOUND;\n IF same_pair THEN\n  saved_ports:=kaname._authority_same_pair_exec_acl_v1(p_runtime::oid,p_role::oid,NULL::oid[]);\n END IF;\n PERFORM kaname.authority_role_actor_grant_v1(p_role);\n IF same_pair THEN\n  PERFORM kaname._authority_same_pair_exec_acl_v1(p_runtime::oid,p_role::oid,saved_ports);\n END IF;"]]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         '240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13',
         'e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7',
         $changes$[[" ('authority_role_actor_login_configure_v1(regrole,regrole)','cd132bea40d552c8160a514600d81dce975b27fc503e4e0e01ad925c90f3654e',false,'v',true,'private'),"," ('authority_role_actor_login_configure_v1(regrole,regrole)','1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13',false,'v',true,'private'),\n ('_authority_gen1_creation_refresh_acl_v1(oid,oid[],boolean)','fe16d6f5a27c9f6e521cc8faabe1dd43f963b69f8fa4baf6e2155b0ac000248e',false,'v',true,'private'),\n ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])','df3232eb665b48b383b72c0a97cbe3c7fefc2415b545826cee5850d553d2f870',false,'v',true,'private'),\n ('_authority_protocol_grant_runtime_generation1(regrole)','b29e1cc69cb3e9b3ee249e60d05a0c5e88ec28537d162a295e8375edbd6ad916',false,'v',true,'preserve'),"]]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68',
         '9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8',
         $changes$[["240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13","e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7"],["6769af21b1bf8c88844728c159f849ca77f86a65283c467c604918c22c9eacdd","b29e1cc69cb3e9b3ee249e60d05a0c5e88ec28537d162a295e8375edbd6ad916"]]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'b931014b8e39e6fb5a3c5aab6c959e44dc11e30ffa6fe04a29e2e3215369b90c',
         '74e0dd370b8491f3de714295d2f62f4185ed5e4f466f8f4dac83225f97f23525',
         $changes$[["240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13","e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7"],["7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68","9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8"]]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c',
         '91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd',
         $changes$[["7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68","9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8"]]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'fc5a47d45920bebb024b2076506be6877acd47c127e836123f60c8887c52cafe',
         '436038f1d6cdff2d09372eb2f6b91d59d33b009695281c070f7c1d8f3f26a0ee',
         $changes$[["51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c","91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd"]]$changes$::jsonb)
    ) AS changes(signature,before_sha,after_sha,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_sha THEN
            RAISE EXCEPTION 'Gen1 ACL refresh predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF (length(rewritten)-length(replace(rewritten,edit->>0,'')))/length(edit->>0)<>1 THEN
                RAISE EXCEPTION 'Gen1 ACL refresh boundary differs: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.after_sha THEN
            RAISE EXCEPTION 'Gen1 ACL refresh contract differs: %',item.signature USING ERRCODE='55000';
        END IF;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0 THEN
            RAISE EXCEPTION 'Gen1 ACL refresh source delimiter differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.after_sha THEN
            RAISE EXCEPTION 'Gen1 ACL refresh installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 ACL refresh writer closure differs' USING ERRCODE='55000';
    END IF;
END;
$acl_refresh_pins$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $acl_refresh_pins$
DECLARE item record; edit jsonb; fn regprocedure; original text; definition text; rewritten text; marker text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 ACL refresh predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '436038f1d6cdff2d09372eb2f6b91d59d33b009695281c070f7c1d8f3f26a0ee',
         'fc5a47d45920bebb024b2076506be6877acd47c127e836123f60c8887c52cafe',
         $changes$[["91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd","51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c"]]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd',
         '51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c',
         $changes$[["9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8","7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68"]]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '74e0dd370b8491f3de714295d2f62f4185ed5e4f466f8f4dac83225f97f23525',
         'b931014b8e39e6fb5a3c5aab6c959e44dc11e30ffa6fe04a29e2e3215369b90c',
         $changes$[["9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8","7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68"],["e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7","240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13"]]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8',
         '7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68',
         $changes$[["b29e1cc69cb3e9b3ee249e60d05a0c5e88ec28537d162a295e8375edbd6ad916","6769af21b1bf8c88844728c159f849ca77f86a65283c467c604918c22c9eacdd"],["e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7","240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13"]]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7',
         '240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13',
         $changes$[[" ('authority_role_actor_login_configure_v1(regrole,regrole)','1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13',false,'v',true,'private'),\n ('_authority_gen1_creation_refresh_acl_v1(oid,oid[],boolean)','fe16d6f5a27c9f6e521cc8faabe1dd43f963b69f8fa4baf6e2155b0ac000248e',false,'v',true,'private'),\n ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])','df3232eb665b48b383b72c0a97cbe3c7fefc2415b545826cee5850d553d2f870',false,'v',true,'private'),\n ('_authority_protocol_grant_runtime_generation1(regrole)','b29e1cc69cb3e9b3ee249e60d05a0c5e88ec28537d162a295e8375edbd6ad916',false,'v',true,'preserve'),"," ('authority_role_actor_login_configure_v1(regrole,regrole)','cd132bea40d552c8160a514600d81dce975b27fc503e4e0e01ad925c90f3654e',false,'v',true,'private'),"]]$changes$::jsonb),
        ('authority_role_actor_login_configure_v1(regrole,regrole)',
         '1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13',
         'cd132bea40d552c8160a514600d81dce975b27fc503e4e0e01ad925c90f3654e',
         $changes$[[" same_pair:=NOT FOUND;\n IF same_pair THEN\n  saved_ports:=kaname._authority_same_pair_exec_acl_v1(p_runtime::oid,p_role::oid,NULL::oid[]);\n END IF;\n PERFORM kaname.authority_role_actor_grant_v1(p_role);\n IF same_pair THEN\n  PERFORM kaname._authority_same_pair_exec_acl_v1(p_runtime::oid,p_role::oid,saved_ports);\n END IF;"," PERFORM kaname.authority_role_actor_grant_v1(p_role);"],[" SELECT p.role_oid,p.runtime_oid,\n  (p.runtime_oid,p.runtime_name,p.role_oid,p.role_name) IS DISTINCT FROM (p_runtime::oid,runtime_name,p_role::oid,role_name)\n INTO previous_oid,previous_runtime,changed FROM kaname.authority_role_actor_login p WHERE p.singleton FOR UPDATE;\n IF changed THEN\n  PERFORM kaname._authority_gen1_creation_refresh_acl_v1(previous_runtime,NULL::oid[],true);\n END IF;\n IF previous_oid<>p_role::oid THEN"," SELECT p.role_oid INTO previous_oid FROM kaname.authority_role_actor_login p WHERE p.singleton FOR UPDATE;\n IF FOUND AND previous_oid<>p_role::oid THEN"],["  PERFORM kaname._authority_gen1_creation_refresh_acl_v1(\n    (SELECT runtime_oid FROM ONLY kaname.authority_role_actor_login WHERE singleton),NULL::oid[],true);\n  DELETE FROM kaname.authority_role_actor_login WHERE singleton RETURNING role_oid INTO previous_oid;","  DELETE FROM kaname.authority_role_actor_login WHERE singleton RETURNING role_oid INTO previous_oid;"],["DECLARE runtime_name name;role_name name;previous_oid oid; same_pair boolean; saved_ports oid[]; previous_runtime oid; changed boolean;","DECLARE runtime_name name;role_name name;previous_oid oid;"]]$changes$::jsonb),
        ('_authority_protocol_grant_runtime_generation1(regrole)',
         'b29e1cc69cb3e9b3ee249e60d05a0c5e88ec28537d162a295e8375edbd6ad916',
         '6769af21b1bf8c88844728c159f849ca77f86a65283c467c604918c22c9eacdd',
         $changes$[[" saved_markers:=kaname._authority_gen1_creation_refresh_acl_v1(p_runtime::oid,NULL::oid[],false);\n FOR target IN SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace\n WHERE n.nspname='kaname' AND c.relkind IN ('r','p','v','m','f') AND left(c.relname,10)='authority_' LOOP\n  EXECUTE format('REVOKE ALL ON TABLE kaname.%I FROM %I',target.relname,runtime_name);\n END LOOP;\n PERFORM kaname._authority_gen1_creation_refresh_acl_v1(p_runtime::oid,saved_markers,false);"," FOR target IN SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace\n WHERE n.nspname='kaname' AND c.relkind IN ('r','p','v','m','f') AND left(c.relname,10)='authority_' LOOP\n  EXECUTE format('REVOKE ALL ON TABLE kaname.%I FROM %I',target.relname,runtime_name);\n END LOOP;"],["DECLARE target record; migration_owner oid; runtime_name text; signature text; saved_markers oid[];","DECLARE target record; migration_owner oid; runtime_name text; signature text;"]]$changes$::jsonb)
    ) AS changes(signature,before_sha,after_sha,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_sha THEN
            RAISE EXCEPTION 'Gen1 ACL refresh predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF (length(rewritten)-length(replace(rewritten,edit->>0,'')))/length(edit->>0)<>1 THEN
                RAISE EXCEPTION 'Gen1 ACL refresh boundary differs: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,edit->>0,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.after_sha THEN
            RAISE EXCEPTION 'Gen1 ACL refresh contract differs: %',item.signature USING ERRCODE='55000';
        END IF;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0 THEN
            RAISE EXCEPTION 'Gen1 ACL refresh source delimiter differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.after_sha THEN
            RAISE EXCEPTION 'Gen1 ACL refresh installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 ACL refresh writer closure differs' USING ERRCODE='55000';
    END IF;
END;
$acl_refresh_pins$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_gen1_creation_refresh_acl_v1(oid,oid[],boolean);
DROP FUNCTION kaname._authority_same_pair_exec_acl_v1(oid,oid,oid[]);
