-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.authority_role_access_label_rule IN ACCESS EXCLUSIVE MODE;

-- The receipt outlives normal revocation and deletion of the binding.
CREATE TABLE kaname.authority_initial_cluster_apply_issuance (
    definition_id uuid PRIMARY KEY,
    definition_revision bigint NOT NULL CHECK (definition_revision>0),
    recipient_user_id text NOT NULL CHECK (octet_length(recipient_user_id) BETWEEN 1 AND 64),
    role_id text NOT NULL UNIQUE CHECK (role_id<>''),
    binding_id text NOT NULL UNIQUE CHECK (binding_id<>''),
    issued_at timestamptz NOT NULL CHECK (isfinite(issued_at))
);

ALTER TABLE ONLY kaname.authority_initial_apply_command ADD COLUMN cluster_recipient_user_id text,
    ADD CONSTRAINT authority_initial_apply_cluster_target CHECK (
        cluster_recipient_user_id IS NULL OR (account_id='' AND project_id=''
            AND octet_length(cluster_recipient_user_id) BETWEEN 1 AND 64));

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_initial_cluster_apply_target_v1(p_definition uuid,p_revision bigint,p_recipient text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $target$
DECLARE proof jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    IF session_user<>current_user OR proof->>'invoker_oid' IS DISTINCT FROM current_user::regrole::oid::text
        OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'kind' IS DISTINCT FROM 'role'
        OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'writer_contract' IS DISTINCT FROM '1'
        OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'typed'
        OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' OR NOT EXISTS (
            SELECT FROM ONLY kaname.authority_writer_contract w
            WHERE w.singleton AND w.required_contract=1 AND w.staged_contract=1) THEN
        RAISE EXCEPTION 'cluster Apply requires the signed owner Gen1 installation entry' USING ERRCODE='42501';
    END IF;
    IF p_definition IS NULL OR p_definition='00000000-0000-0000-0000-000000000000'::uuid
        OR coalesce(p_revision,0)<1 OR coalesce(octet_length(p_recipient),0) NOT BETWEEN 1 AND 64
        OR p_recipient='*' OR btrim(p_recipient)<>p_recipient THEN
        RAISE EXCEPTION 'cluster Apply requires an exact definition revision and user ID' USING ERRCODE='22023';
    END IF;

    -- Hold the same definition frontier as the owner declaration path. A second
    -- initial issuance waits here and then sees the committed receipt.
    LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE ROW EXCLUSIVE MODE;
    PERFORM 1 FROM ONLY kaname.authority_access_label_definition d
    JOIN ONLY kaname.clusters c ON (d.scope_kind,d.scope_id)=('cluster',c.id)
    JOIN ONLY kaname.catalog_resource r ON (r.module,r.resource)=(d.module,d.resource) AND r.live
    JOIN ONLY kaname.catalog_module m ON m.module=r.module AND m.live
    JOIN ONLY kaname.users u ON u.id=p_recipient AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL
    WHERE c.id='cluster_root' AND (d.module,d.resource)=('iam','account') AND (d.id,d.revision)=(p_definition,p_revision)
        AND EXISTS (SELECT FROM ONLY kaname.authority_access_label_value v WHERE v.definition_id=d.id)
    FOR UPDATE OF d FOR SHARE OF c,r,m,u;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'cluster Apply target does not match the live definition and an active verified user'
            USING ERRCODE='42501';
    END IF;
END;
$target$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_initial_cluster_apply_project_v1(
    p_definition uuid,p_revision bigint,p_recipient text,p_role text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $project$
BEGIN
    PERFORM kaname._authority_initial_cluster_apply_target_v1(p_definition,p_revision,p_recipient);
    IF pg_trigger_depth()<>0 OR coalesce(octet_length(p_role),0) NOT BETWEEN 1 AND 64 THEN
        RAISE EXCEPTION 'cluster Apply requires an exact new role' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.authority_initial_apply_command IN ROW EXCLUSIVE MODE;
    IF kaname._authority_initial_apply_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'cluster Apply command storage differs' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.authority_initial_apply_command(
        backend,transaction_id,account_id,project_id,definition_id,definition_revision,role_id,cluster_recipient_user_id)
    VALUES(pg_backend_pid(),pg_current_xact_id(),'','',p_definition,p_revision,p_role,p_recipient);
    IF EXISTS (SELECT FROM ONLY kaname.authority_initial_apply_command WHERE backend=pg_backend_pid()) THEN
        RAISE EXCEPTION 'cluster Apply command did not complete' USING ERRCODE='40001';
    END IF;
END;
$project$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_initial_cluster_apply_finish_v1(
    p_definition uuid,p_revision bigint,p_recipient text,p_role text,p_xid xid8
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $finish$
BEGIN
    PERFORM kaname._authority_initial_cluster_apply_target_v1(p_definition,p_revision,p_recipient);
    IF NOT EXISTS (
        SELECT FROM ONLY kaname.authority_initial_cluster_apply_issuance i
        JOIN ONLY kaname.roles r ON r.id=i.role_id
        CROSS JOIN LATERAL kaname.authority_access_label_role_compile_v1(r.rules) compiled
        JOIN ONLY kaname.authority_role_access_label_rule p ON (p.role_id,p.rule_fp,p.definition_id)
            =(r.id,compiled.rule_fp,compiled.definition_id)
        JOIN ONLY kaname.access_bindings b ON (b.id,b.role_id)=(i.binding_id,r.id)
        JOIN ONLY kaname.access_binding_subjects s ON (s.binding_id,s.subject_type,s.subject_id)=(b.id,'user',p_recipient)
            AND (s.resource_type,s.resource_id)=(b.resource_type,b.resource_id)
        WHERE (i.definition_id,i.definition_revision,i.role_id,i.recipient_user_id)=(p_definition,p_revision,p_role,p_recipient)
            AND i.xmin=p_xid::xid AND r.xmin=p_xid::xid AND p.xmin=p_xid::xid AND b.xmin=p_xid::xid AND s.xmin=p_xid::xid
            AND p.definition_id=i.definition_id AND r.live AND r.is_system AND r.cluster_id='cluster_root'
            AND r.owner_module IS NULL AND r.account_id IS NULL AND r.project_id IS NULL
            AND r.name='access-label-apply-'||p_definition::text AND r.permissions='[]'::jsonb
            AND r.rules=jsonb_build_array(jsonb_build_object('module','iam','resources',jsonb_build_array('accessLabel'),
                'verbs',jsonb_build_array('apply'),'resource_names',jsonb_build_array(p_definition::text)))
            AND (b.subject_type,b.subject_id)=('user',p_recipient) AND (b.scope,b.resource_type,b.resource_id)=(1,'cluster','cluster_root')
            AND b.status='ACTIVE' AND b.grant_capability_version=1 AND b.delegation_id IS NULL
            AND NOT b.is_system AND NOT b.deletion_protection AND b.granted_relation='' AND b.expires_at IS NULL
            AND b.revoked_at IS NULL AND b.target='{"allInScope":true}'::jsonb AND b.target_digest='all'
            AND (SELECT count(*) FROM (SELECT FROM ONLY kaname.authority_role_access_label_rule q WHERE q.role_id=r.id LIMIT 2) rows)=1
            AND (SELECT count(*) FROM (SELECT FROM ONLY kaname.access_bindings q WHERE q.role_id=r.id LIMIT 2) rows)=1
            AND (SELECT count(*) FROM (SELECT FROM ONLY kaname.access_binding_subjects q WHERE q.binding_id=b.id LIMIT 2) rows)=1
    ) THEN
        RAISE EXCEPTION 'cluster Apply issuance differs from its exact role, projection, binding or receipt' USING ERRCODE='42501';
    END IF;
END;
$finish$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE grantee record; fn regprocedure;
BEGIN
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.authority_initial_cluster_apply_issuance'::regclass AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON kaname.authority_initial_cluster_apply_issuance FROM %s',
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
    END LOOP;
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_initial_cluster_apply_target_v1(uuid,bigint,text)'::regprocedure,
        'kaname._authority_initial_cluster_apply_project_v1(uuid,bigint,text,text)'::regprocedure,
        'kaname._authority_initial_cluster_apply_finish_v1(uuid,bigint,text,text,xid8)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE item record; fn regprocedure; original text; definition text; body text; marker text; edit jsonb;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'cluster Apply storage predecessor differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_initial_apply_execute_v1()','3d37cadf2e8018b161786cca08c06a76f436660a88d62f6ef1fa63430fc9943e',
         'b23a2d2e1cd0753b1c7fab05fafa8c15d5eacc313bfc62aa71bcaca9558ce276',$changes$[
 [
  "    PERFORM kaname._authority_initial_access_label_apply_target_v1(\n        NEW.account_id,NEW.project_id,NEW.definition_id,NEW.definition_revision);",
  "    IF NEW.cluster_recipient_user_id IS NULL THEN\n        PERFORM kaname._authority_initial_access_label_apply_target_v1(\n            NEW.account_id,NEW.project_id,NEW.definition_id,NEW.definition_revision);\n    ELSE\n        PERFORM kaname._authority_initial_cluster_apply_target_v1(\n            NEW.definition_id,NEW.definition_revision,NEW.cluster_recipient_user_id);\n    END IF;"
 ],
 [
  "    WHERE r.id=NEW.role_id AND r.xmin=pg_current_xact_id()::xid AND r.live AND NOT r.is_system AND r.permissions='[]'::jsonb\n        AND r.rules=expected_rules AND r.cluster_id IS NULL AND r.owner_module IS NULL\n        AND ((NEW.project_id='' AND r.account_id=NEW.account_id AND r.project_id IS NULL)\n            OR (NEW.project_id<>'' AND r.account_id IS NULL AND r.project_id=NEW.project_id))",
  "    WHERE r.id=NEW.role_id AND r.xmin=pg_current_xact_id()::xid AND r.live AND r.permissions='[]'::jsonb\n        AND r.rules=expected_rules AND r.owner_module IS NULL\n        AND ((NEW.cluster_recipient_user_id IS NULL AND NOT r.is_system AND r.cluster_id IS NULL\n              AND ((NEW.project_id='' AND r.account_id=NEW.account_id AND r.project_id IS NULL)\n                OR (NEW.project_id<>'' AND r.account_id IS NULL AND r.project_id=NEW.project_id)))\n            OR (NEW.cluster_recipient_user_id IS NOT NULL AND r.is_system AND r.cluster_id='cluster_root'\n                AND r.name='access-label-apply-'||NEW.definition_id::text AND r.account_id IS NULL AND r.project_id IS NULL))"
 ],
 [
  "        OR EXISTS (SELECT FROM ONLY kaname.authority_role_access_label_rule p",
  "        OR (NEW.cluster_recipient_user_id IS NOT NULL AND EXISTS (\n            SELECT FROM ONLY kaname.authority_initial_cluster_apply_issuance i\n            WHERE i.definition_id=NEW.definition_id OR i.role_id=NEW.role_id))\n        OR EXISTS (SELECT FROM ONLY kaname.authority_role_access_label_rule p"
 ]
]$changes$::jsonb),
        ('_authority_initial_apply_complete_v1()','091d940f64e9df669a358c70614019093842d2bbf90d5248785fb94433c53262',
         '816413cbd0d1c6ef39161c479bb54ec07b6de6186c9c46ea6b259f7a4ec26e63',$changes$[
 [
  "    recipient:=kaname._authority_initial_access_label_apply_target_v1(",
  "    IF NEW.cluster_recipient_user_id IS NOT NULL THEN\n        PERFORM kaname._authority_initial_cluster_apply_finish_v1(\n            NEW.definition_id,NEW.definition_revision,NEW.cluster_recipient_user_id,NEW.role_id,NEW.transaction_id);\n        RETURN NULL;\n    END IF;\n    recipient:=kaname._authority_initial_access_label_apply_target_v1("
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()','21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247',
         '01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e',$changes$[
 [
  "3d37cadf2e8018b161786cca08c06a76f436660a88d62f6ef1fa63430fc9943e",
  "b23a2d2e1cd0753b1c7fab05fafa8c15d5eacc313bfc62aa71bcaca9558ce276"
 ],
 [
  "091d940f64e9df669a358c70614019093842d2bbf90d5248785fb94433c53262",
  "816413cbd0d1c6ef39161c479bb54ec07b6de6186c9c46ea6b259f7a4ec26e63"
 ],
 [
  " ('_authority_initial_apply_storage_v1()','7cc81537848eeaba9b8556929aea88af64c54172e0d4b5cb0872a5c9885be3c2',false,'s',true,'private'),",
  " ('_authority_initial_apply_storage_v1()','7cc81537848eeaba9b8556929aea88af64c54172e0d4b5cb0872a5c9885be3c2',false,'s',true,'private'),\n ('_authority_initial_cluster_apply_target_v1(uuid,bigint,text)','b7502aada1e59652acf40e2a690bd2445e51f25d6a3777bc0d9761d42b75f5df',false,'v',true,'private'),\n ('_authority_initial_cluster_apply_project_v1(uuid,bigint,text,text)','51955db132ad7ab7c2d06051919803724db993e63532b9d467ada19559e16e21',false,'v',true,'private'),\n ('_authority_initial_cluster_apply_finish_v1(uuid,bigint,text,text,xid8)','75cecba4143cf97b2e791cc27acf89571eec923b0f976804f24fd455aac4cad0',false,'v',true,'private'),"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()','f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5',
         'adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39',$changes$[
 [
  "21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247",
  "01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081',
         'b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047',$changes$[
 [
  "f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5",
  "adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','5923cdc740771c2458787583d33bfea4697003d1b97f1473e4eaa6b3251c6fc8',
         'bc1c198cfa78782516427e83e52bdb599867c5cc17faa4720dcd7ad434d055a9',$changes$[
 [
  "21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247",
  "01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e"
 ],
 [
  "f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5",
  "adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','32811d73f4b8cd6fe26f59121c5f6e272853e9f12a93f94b53aa1e3f5256a08e',
         '20166360a34feea7fcedb0c0568feaea0a4d711a2156f331be39ff2e6ba579b6',$changes$[
 [
  "0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081",
  "b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047"
 ]
]$changes$::jsonb)
    ) AS pins(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'cluster Apply predecessor body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'cluster Apply replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'cluster Apply replacement body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'cluster Apply installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'cluster Apply storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.authority_role_access_label_rule IN ACCESS EXCLUSIVE MODE;
LOCK TABLE ONLY kaname.authority_initial_cluster_apply_issuance IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $history$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_initial_cluster_apply_issuance) THEN
        RAISE EXCEPTION 'cluster Apply issuance history must be retained' USING ERRCODE='55000';
    END IF;
END;
$history$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE item record; fn regprocedure; original text; definition text; body text; marker text; edit jsonb;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'cluster Apply storage predecessor differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','20166360a34feea7fcedb0c0568feaea0a4d711a2156f331be39ff2e6ba579b6',
         '32811d73f4b8cd6fe26f59121c5f6e272853e9f12a93f94b53aa1e3f5256a08e',$changes$[
 [
  "b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047",
  "0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','bc1c198cfa78782516427e83e52bdb599867c5cc17faa4720dcd7ad434d055a9',
         '5923cdc740771c2458787583d33bfea4697003d1b97f1473e4eaa6b3251c6fc8',$changes$[
 [
  "adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39",
  "f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5"
 ],
 [
  "01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e",
  "21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','b0af57511fa0cc137525a4c76e6e97624cebd92d7af2b470ded4f8f917e0b047',
         '0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081',$changes$[
 [
  "adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39",
  "f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()','adaeb4c0386265d6754de73fe9c3dbbd838bddabd7d9a44011ab4c26a540ca39',
         'f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5',$changes$[
 [
  "01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e",
  "21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()','01efc8a1f5cd2abc4e05968c222438b7db05873a787ec7e4d0f2bcad6ae6352e',
         '21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247',$changes$[
 [
  " ('_authority_initial_apply_storage_v1()','7cc81537848eeaba9b8556929aea88af64c54172e0d4b5cb0872a5c9885be3c2',false,'s',true,'private'),\n ('_authority_initial_cluster_apply_target_v1(uuid,bigint,text)','b7502aada1e59652acf40e2a690bd2445e51f25d6a3777bc0d9761d42b75f5df',false,'v',true,'private'),\n ('_authority_initial_cluster_apply_project_v1(uuid,bigint,text,text)','51955db132ad7ab7c2d06051919803724db993e63532b9d467ada19559e16e21',false,'v',true,'private'),\n ('_authority_initial_cluster_apply_finish_v1(uuid,bigint,text,text,xid8)','75cecba4143cf97b2e791cc27acf89571eec923b0f976804f24fd455aac4cad0',false,'v',true,'private'),",
  " ('_authority_initial_apply_storage_v1()','7cc81537848eeaba9b8556929aea88af64c54172e0d4b5cb0872a5c9885be3c2',false,'s',true,'private'),"
 ],
 [
  "816413cbd0d1c6ef39161c479bb54ec07b6de6186c9c46ea6b259f7a4ec26e63",
  "091d940f64e9df669a358c70614019093842d2bbf90d5248785fb94433c53262"
 ],
 [
  "b23a2d2e1cd0753b1c7fab05fafa8c15d5eacc313bfc62aa71bcaca9558ce276",
  "3d37cadf2e8018b161786cca08c06a76f436660a88d62f6ef1fa63430fc9943e"
 ]
]$changes$::jsonb),
        ('_authority_initial_apply_complete_v1()','816413cbd0d1c6ef39161c479bb54ec07b6de6186c9c46ea6b259f7a4ec26e63',
         '091d940f64e9df669a358c70614019093842d2bbf90d5248785fb94433c53262',$changes$[
 [
  "    IF NEW.cluster_recipient_user_id IS NOT NULL THEN\n        PERFORM kaname._authority_initial_cluster_apply_finish_v1(\n            NEW.definition_id,NEW.definition_revision,NEW.cluster_recipient_user_id,NEW.role_id,NEW.transaction_id);\n        RETURN NULL;\n    END IF;\n    recipient:=kaname._authority_initial_access_label_apply_target_v1(",
  "    recipient:=kaname._authority_initial_access_label_apply_target_v1("
 ]
]$changes$::jsonb),
        ('_authority_initial_apply_execute_v1()','b23a2d2e1cd0753b1c7fab05fafa8c15d5eacc313bfc62aa71bcaca9558ce276',
         '3d37cadf2e8018b161786cca08c06a76f436660a88d62f6ef1fa63430fc9943e',$changes$[
 [
  "        OR (NEW.cluster_recipient_user_id IS NOT NULL AND EXISTS (\n            SELECT FROM ONLY kaname.authority_initial_cluster_apply_issuance i\n            WHERE i.definition_id=NEW.definition_id OR i.role_id=NEW.role_id))\n        OR EXISTS (SELECT FROM ONLY kaname.authority_role_access_label_rule p",
  "        OR EXISTS (SELECT FROM ONLY kaname.authority_role_access_label_rule p"
 ],
 [
  "    WHERE r.id=NEW.role_id AND r.xmin=pg_current_xact_id()::xid AND r.live AND r.permissions='[]'::jsonb\n        AND r.rules=expected_rules AND r.owner_module IS NULL\n        AND ((NEW.cluster_recipient_user_id IS NULL AND NOT r.is_system AND r.cluster_id IS NULL\n              AND ((NEW.project_id='' AND r.account_id=NEW.account_id AND r.project_id IS NULL)\n                OR (NEW.project_id<>'' AND r.account_id IS NULL AND r.project_id=NEW.project_id)))\n            OR (NEW.cluster_recipient_user_id IS NOT NULL AND r.is_system AND r.cluster_id='cluster_root'\n                AND r.name='access-label-apply-'||NEW.definition_id::text AND r.account_id IS NULL AND r.project_id IS NULL))",
  "    WHERE r.id=NEW.role_id AND r.xmin=pg_current_xact_id()::xid AND r.live AND NOT r.is_system AND r.permissions='[]'::jsonb\n        AND r.rules=expected_rules AND r.cluster_id IS NULL AND r.owner_module IS NULL\n        AND ((NEW.project_id='' AND r.account_id=NEW.account_id AND r.project_id IS NULL)\n            OR (NEW.project_id<>'' AND r.account_id IS NULL AND r.project_id=NEW.project_id))"
 ],
 [
  "    IF NEW.cluster_recipient_user_id IS NULL THEN\n        PERFORM kaname._authority_initial_access_label_apply_target_v1(\n            NEW.account_id,NEW.project_id,NEW.definition_id,NEW.definition_revision);\n    ELSE\n        PERFORM kaname._authority_initial_cluster_apply_target_v1(\n            NEW.definition_id,NEW.definition_revision,NEW.cluster_recipient_user_id);\n    END IF;",
  "    PERFORM kaname._authority_initial_access_label_apply_target_v1(\n        NEW.account_id,NEW.project_id,NEW.definition_id,NEW.definition_revision);"
 ]
]$changes$::jsonb)
    ) AS pins(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'cluster Apply predecessor body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'cluster Apply replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'cluster Apply replacement body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'cluster Apply installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'cluster Apply storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_initial_cluster_apply_finish_v1(uuid,bigint,text,text,xid8);
DROP FUNCTION kaname._authority_initial_cluster_apply_project_v1(uuid,bigint,text,text);
DROP FUNCTION kaname._authority_initial_cluster_apply_target_v1(uuid,bigint,text);
ALTER TABLE ONLY kaname.authority_initial_apply_command DROP COLUMN cluster_recipient_user_id;
DROP TABLE kaname.authority_initial_cluster_apply_issuance;
