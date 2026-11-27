-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.user_oauth_clients IN ACCESS EXCLUSIVE MODE;

-- Both Gen1 phases keep consumer ABI 2 but enter as contract 1 participants.
-- The already published FULL path still requires decision purpose.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_profile_v1(p_contract integer,p_model text,p_catalog text,p_projector text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $profile$
BEGIN
    RETURN EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
        CROSS JOIN ONLY kaname.authority_semantic_identity a CROSS JOIN ONLY kaname.authority_writer_protocol w
        CROSS JOIN ONLY kaname.authority_bundle_handoff b
        WHERE c.singleton AND a.singleton AND w.singleton AND b.singleton
          AND c.required_contract=p_contract AND c.staged_contract=p_contract
          AND w.protocol_version=1 AND a.protocol_version=1
          AND (a.model_id,a.catalog_id,a.projector_version)=(p_model,p_catalog,p_projector)
          AND (b.model_id,b.catalog_id,b.projector_version)=(p_model,p_catalog,p_projector)
          AND ((p_contract=1 AND a.phase='prepared' AND w.enforcement='compatibility')
            OR (p_contract IN (1,2) AND a.phase='active' AND w.enforcement='strict')));
END;
$profile$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_frame_v1(p_proof jsonb) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $frame$
DECLARE required integer;
BEGIN
    IF p_proof->>'writer_contract'='1' AND p_proof->>'purpose'='participant' THEN
        required:=1;
    ELSIF p_proof->>'writer_contract'='2' AND p_proof->>'purpose'='decision' THEN
        required:=2;
    ELSE
        RETURN false;
    END IF;
    RETURN kaname._authority_user_token_issue_profile_v1(required,p_proof->>'model_id',p_proof->>'catalog_id',p_proof->>'projector_version');
END;
$frame$;
-- +goose StatementEnd

-- Only this fixed identity consumer can enter Gen1 through the enrolled seat.
-- Generic Gen1 entry remains outside the seat's ACL.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_token_issue_enter_gen1_v1(p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true
       OR kaname.authority_user_token_issue_ready_v1() IS DISTINCT FROM true
       OR kaname._authority_user_token_issue_profile_v1(1,p_model,p_catalog,p_projector) IS DISTINCT FROM true
       OR kaname.authority_role_actor_publication_matches_v1(0,'',p_catalog) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token entry requires the enrolled Gen1 identity' USING ERRCODE='42501';
    END IF;
    RETURN kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant',p_population);
END;
$entry$;
-- +goose StatementEnd

CREATE TRIGGER authority_user_token_issue_no_truncate BEFORE TRUNCATE ON kaname.user_oauth_clients
FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_user_token_issue_insert_v1();
ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue_no_truncate;

-- Narrow, reversible edits pin both the predecessor and resulting command
-- bodies. The owner-only helper also serves the Down migration.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_rewrite_gen1_v1(p_up boolean) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $rewrite$
DECLARE item record; edit record; fn regprocedure; original text; revised text; definition text;
    marker text; before_text text; after_text text; expected text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    IF p_up IS NULL THEN RAISE EXCEPTION 'user token migration direction missing' USING ERRCODE='22023'; END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_user_token_issue_receipt_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz)','ae69d38189d61ce00ef5848919d793bd34c6d0dfe71b643eecd63edc1feffd7a','86b8ae4a9cc564eb3925508ec52450ff3924a2b2049df6af0d1df59e59074526',ARRAY[
            ARRAY[$from$IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'$from$,$to$IF proof->>'kind' IS DISTINCT FROM 'identity' OR kaname._authority_user_token_issue_frame_v1(proof) IS DISTINCT FROM true$to$],
            ARRAY[$from$OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'consumer_abi' IS DISTINCT FROM '2'$from$,$to$OR proof->>'consumer_abi' IS DISTINCT FROM '2'$to$],
            ARRAY[$from$'nonce',proof->'nonce','executor_oid',pair.role_oid,'executor_name',pair.role_name,$from$,$to$'nonce',proof->'nonce','writer_contract',proof->'writer_contract','purpose',proof->'purpose',
        'executor_oid',pair.role_oid,'executor_name',pair.role_name,$to$]]),
        ('_authority_user_token_issue_write_code_v1()','5350742525d8189d5b6084c835ff5df141e7c61d3ae61b25b20ebaf6c55c2777','dba2b0b4d9fffe16e62494025b7c7ad0805d5051d3668c6685d4c557070b5b5c',ARRAY[
            ARRAY[$from$ae69d38189d61ce00ef5848919d793bd34c6d0dfe71b643eecd63edc1feffd7a$from$,$to$86b8ae4a9cc564eb3925508ec52450ff3924a2b2049df6af0d1df59e59074526$to$]]),
        ('authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)','0fc4bf3d41ca995cb1a11d7b017cd74809db562ad601063c95f4a654c04d50f0','87cf9fa5a364e78fede8c16c4b6ac48a8e9e93f9cd36c17ca626f91ee034792b',ARRAY[
            ARRAY[$from$IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'$from$,$to$IF proof->>'kind' IS DISTINCT FROM 'identity' OR kaname._authority_user_token_issue_frame_v1(proof) IS DISTINCT FROM true$to$],
            ARRAY[$from$OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$from$,$to$OR proof->>'mode' IS DISTINCT FROM 'global'$to$]]),
        ('_authority_user_token_issue_insert_v1()','5d46117d789f43592a5733034675c54fd06ff105a9fc397222b83bfc298c50bb','4a93180a057f6d57b31b0bb592823aecde5e43ecd9db1f7f6cdaadf794db61fd',ARRAY[
            ARRAY[$from$IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'$from$,$to$IF proof->>'kind' IS DISTINCT FROM 'identity' OR kaname._authority_user_token_issue_frame_v1(proof) IS DISTINCT FROM true$to$],
            ARRAY[$from$OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'consumer_abi' IS DISTINCT FROM '2'$from$,$to$OR proof->>'consumer_abi' IS DISTINCT FROM '2'$to$],
            ARRAY[$from$BEGIN
    IF TG_RELID$from$,$to$BEGIN
    IF TG_OP='TRUNCATE' THEN
        RAISE EXCEPTION 'guarded user token storage cannot be truncated' USING ERRCODE='42501';
    END IF;
    IF TG_RELID$to$]]),
        ('_authority_user_token_issue_admission_v1(oid)','7623f5cc321c0b3610f928617e3a239f1dc0b6564309cbf53313c216fd3d051a','49037a99f023a0ec4cc39bd9fbe3f8585916f08fc68bea6fe821476e9a0c5641',ARRAY[
            ARRAY[$from$5350742525d8189d5b6084c835ff5df141e7c61d3ae61b25b20ebaf6c55c2777$from$,$to$dba2b0b4d9fffe16e62494025b7c7ad0805d5051d3668c6685d4c557070b5b5c$to$],
            ARRAY[$from$5d46117d789f43592a5733034675c54fd06ff105a9fc397222b83bfc298c50bb$from$,$to$4a93180a057f6d57b31b0bb592823aecde5e43ecd9db1f7f6cdaadf794db61fd$to$],
            ARRAY[$from$0fc4bf3d41ca995cb1a11d7b017cd74809db562ad601063c95f4a654c04d50f0$from$,$to$87cf9fa5a364e78fede8c16c4b6ac48a8e9e93f9cd36c17ca626f91ee034792b$to$],
            ARRAY[$from$          AND kaname._authority_user_token_issue_model_v1(b.model_source))$from$,$to$          AND kaname._authority_user_token_issue_model_v1(b.model_source)
          AND (kaname._authority_user_token_issue_profile_v1(1,b.model_id,b.catalog_id,b.projector_version)
            OR kaname._authority_user_token_issue_profile_v1(2,b.model_id,b.catalog_id,b.projector_version)))$to$],
            ARRAY[$from$      AND EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname='user_oauth_clients_quota_count'$from$,$to$      AND EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname='authority_user_token_issue_no_truncate'
          AND t.tgfoid='kaname._authority_user_token_issue_insert_v1()'::regprocedure AND t.tgtype=34 AND t.tgenabled='A'
          AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0 AND NOT(t.tgdeferrable OR t.tginitdeferred)
          AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgargs=''::bytea AND t.tgqual IS NULL
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)
      AND EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname='user_oauth_clients_quota_count'$to$],
            ARRAY[$from$          ('_authority_user_token_issue_write_code_v1()'$from$,$to$          ('_authority_user_token_issue_profile_v1(integer,text,text,text)','boolean'::regtype,false,
           ARRAY['p_contract','p_model','p_catalog','p_projector'],'036735448dae47f4c343c3029d3f6915b51cc17bedfd748c4d790433d3d781a1'),
          ('_authority_user_token_issue_frame_v1(jsonb)','boolean'::regtype,false,ARRAY['p_proof'],'610d177e8b6743415a1894df1a05ec4bc2c795a274ffd313eea1e76c0363549b'),
          ('authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)','timestamptz'::regtype,true,
           ARRAY['p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name'],'baf7a02193a170b42baff0490a0821b63c97984e68eba162d05f01966f0156f4'),
          ('_authority_user_token_issue_write_code_v1()'$to$]]),
        ('authority_user_token_issue_install_v1(regrole,regrole,text,text,text,bigint,text)','f5819620fb2cd71ea61230b12b88d19047f65267d8b89e37708a33c9d2f1f941','e57c6a59481b3ffe69a16e2c1bdaa1ec1bf6e962538a8c7582fa617b5e0a6c97',ARRAY[
            ARRAY[$from$        OR kaname.authority_full_contract_validate_v3(p_model,p_catalog,p_projector) IS DISTINCT FROM true$from$,$to$        OR (CASE WHEN kaname._authority_user_token_issue_profile_v1(1,p_model,p_catalog,p_projector) THEN p_revision=0
                 ELSE kaname.authority_full_contract_validate_v3(p_model,p_catalog,p_projector) END) IS DISTINCT FROM true$to$],
            ARRAY[$from$requires the active FULL identity$from$,$to$requires a signed Gen1 or FULL identity$to$],
            ARRAY[$from$        'kaname.authority_user_token_issue_ready_v1()'::regprocedure,$from$,$to$        'kaname.authority_user_token_issue_ready_v1()'::regprocedure,
        'kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)'::regprocedure,$to$],
            ARRAY[$from$    ALTER TABLE kaname.user_oauth_clients ENABLE ALWAYS TRIGGER authority_user_token_issue;$from$,$to$    ALTER TABLE kaname.user_oauth_clients ENABLE ALWAYS TRIGGER authority_user_token_issue;
    ALTER TABLE kaname.user_oauth_clients ENABLE ALWAYS TRIGGER authority_user_token_issue_no_truncate;$to$]]),
        ('authority_user_token_issue_uninstall_v1()','2b1fdf5cc51f05646cf73d959e6af13d9d3a986c6f75163efc134076c2781cae','ef4232a7aabc9abc8c50d5c4d3ed7878ca4970ccc2daa173ebb2258044deebc1',ARRAY[
            ARRAY[$from$        WHERE p.oid IN ('kaname.authority_user_token_issue_ready_v1()'::regprocedure,$from$,$to$        WHERE p.oid IN ('kaname.authority_user_token_issue_ready_v1()'::regprocedure,
              'kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)'::regprocedure,$to$],
            ARRAY[$from$    ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue;$from$,$to$    ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue;
    ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue_no_truncate;$to$]])
    ) e(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected:=CASE WHEN p_up THEN item.prior ELSE item.installed END;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'user token command predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        revised:=original;
        FOR edit IN SELECT i FROM generate_subscripts(item.edits,1) i
                    ORDER BY CASE WHEN p_up THEN i ELSE -i END LOOP
            before_text:=item.edits[edit.i][CASE WHEN p_up THEN 1 ELSE 2 END];
            after_text:=item.edits[edit.i][CASE WHEN p_up THEN 2 ELSE 1 END];
            IF before_text='' OR octet_length(revised)-octet_length(replace(revised,before_text,''))<>octet_length(before_text) THEN
                RAISE EXCEPTION 'user token command edit is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            revised:=replace(revised,before_text,after_text);
        END LOOP;
        expected:=CASE WHEN p_up THEN item.installed ELSE item.prior END;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(revised,'UTF8')),'hex') IS DISTINCT FROM expected THEN
            RAISE EXCEPTION 'user token command edit differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(revised));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn) IS DISTINCT FROM expected THEN
            RAISE EXCEPTION 'user token command installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$rewrite$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE grant_row record; mode "char"; seat name; executor oid;
    entry regprocedure:='kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)'::regprocedure;
BEGIN
    FOR grant_row IN SELECT p.oid::regprocedure fn,a.grantee,r.rolname
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN (entry,
            'kaname._authority_user_token_issue_profile_v1(integer,text,text,text)'::regprocedure,
            'kaname._authority_user_token_issue_frame_v1(jsonb)'::regprocedure,
            'kaname._authority_user_token_issue_rewrite_gen1_v1(boolean)'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',grant_row.fn,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
    END LOOP;
    PERFORM kaname._authority_user_token_issue_rewrite_gen1_v1(true);
    SELECT tgenabled INTO STRICT mode FROM pg_trigger WHERE tgrelid='kaname.user_oauth_clients'::regclass
        AND tgname='authority_user_token_issue';
    IF mode='A' THEN
        SELECT r.oid,r.rolname INTO STRICT executor,seat FROM ONLY kaname.authority_role_actor_login e
            JOIN pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name) WHERE e.singleton;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',entry,seat);
        ALTER TABLE kaname.user_oauth_clients ENABLE ALWAYS TRIGGER authority_user_token_issue_no_truncate;
        IF kaname._authority_user_token_issue_admission_v1(executor) IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'existing user token enrollment differs' USING ERRCODE='55000';
        END IF;
    ELSIF mode<>'D' THEN
        RAISE EXCEPTION 'existing user token guard mode differs' USING ERRCODE='55000';
    END IF;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.user_oauth_clients IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $rollback$
BEGIN
    IF EXISTS(SELECT FROM pg_trigger WHERE tgrelid='kaname.user_oauth_clients'::regclass
        AND tgname IN ('authority_user_token_issue','authority_user_token_issue_no_truncate') AND tgenabled<>'D') THEN
        RAISE EXCEPTION 'deactivate user token admission before downgrading' USING ERRCODE='55000';
    END IF;
    PERFORM kaname._authority_user_token_issue_rewrite_gen1_v1(false);
END;
$rollback$;
-- +goose StatementEnd
DROP TRIGGER authority_user_token_issue_no_truncate ON kaname.user_oauth_clients;
DROP FUNCTION kaname._authority_user_token_issue_rewrite_gen1_v1(boolean);
DROP FUNCTION kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text);
DROP FUNCTION kaname._authority_user_token_issue_frame_v1(jsonb);
DROP FUNCTION kaname._authority_user_token_issue_profile_v1(integer,text,text,text);
