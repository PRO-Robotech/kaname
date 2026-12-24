-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- The two Gen1 executors already hold the group and their own protected
-- preparation. Keep the executor LOGIN outside the operations tables.
-- +goose StatementBegin
CREATE FUNCTION kaname.group_operation_execute(
    p_op text,p_type text,p_actor text,p_group text,p_account text,
    p_sid text,p_issuance text,p_at timestamptz,p_protected boolean
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
#variable_conflict error
DECLARE
    updated_row jsonb;
    result_bytes bytea;
    seat jsonb;
    proof jsonb;
    program jsonb;
    cmd jsonb;
    claim jsonb;
    actor jsonb;
    execution bytea;
    metadata bytea;
    moment timestamptz;
    row_after kaname.groups%ROWTYPE;
    kind constant text := 'type.googleapis.com/kaname.cloud.iam.v1.UpdateGroupMetadata';
BEGIN
    IF pg_is_in_recovery() OR pg_trigger_depth()<>0 OR current_setting('session_replication_role')<>'origin'
       OR has_any_column_privilege(session_user,'kaname.groups','UPDATE')
       OR has_table_privilege(session_user,'kaname.operations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR has_table_privilege(session_user,'kaname.operation_admissions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR has_any_column_privilege(session_user,'kaname.operations','SELECT,INSERT,UPDATE,REFERENCES')
       OR has_any_column_privilege(session_user,'kaname.operation_admissions','SELECT,INSERT,UPDATE,REFERENCES')
       OR current_setting('transaction_isolation')<>'read committed'
       OR nullif(p_op,'') IS NULL OR nullif(p_actor,'') IS NULL
       OR p_type IS NULL OR p_type NOT IN ('user','service_account')
       OR p_group IS NULL OR octet_length(p_group) NOT BETWEEN 1 AND 127
       OR p_account IS NULL OR octet_length(p_account) NOT BETWEEN 1 AND 127
       OR p_sid IS NULL OR p_issuance IS NULL OR p_protected IS NULL
       OR p_at IS NULL OR NOT isfinite(p_at) THEN
        RAISE EXCEPTION 'Group operation unavailable' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    seat:=kaname._authority_role_actor_login_current_v1();
    proof:=kaname.authority_protocol_attestation();
    actor:=jsonb_build_object('type',p_type,'id',p_actor);
    IF seat IS NULL OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
       OR proof->>'writer_contract' IS DISTINCT FROM '1'
       OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR p_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz THEN
        RAISE EXCEPTION 'Group decision changed' USING ERRCODE='42501',CONSTRAINT='group_gen1_metadata_contract';
    END IF;
    IF p_protected THEN
        claim:=kaname._authority_group_gen1_protected_entry_v1(proof);
        cmd:=kaname._authority_metadata_group_command_v1();
        IF claim IS NULL OR claim->'actor' IS DISTINCT FROM actor OR claim->>'group' IS DISTINCT FROM p_group
           OR cmd->'nonce' IS DISTINCT FROM proof->'nonce' OR cmd->>'id' IS DISTINCT FROM p_group
           OR cmd->>'account_id' IS DISTINCT FROM p_account OR cmd->>'phase' IS DISTINCT FROM 'pending'
           OR cmd->'journal_consumed' IS DISTINCT FROM 'false'::jsonb
           OR cmd->'freshness_installed' IS DISTINCT FROM 'false'::jsonb THEN
            RAISE EXCEPTION 'Group command changed' USING ERRCODE='42501',CONSTRAINT='group_operation_target';
        END IF;
    ELSE
        program:=kaname._authority_sequence_store_v3();
        cmd:=program->'frozen';
        IF program->>'family' IS DISTINCT FROM 'metadata' OR program->'selected' IS DISTINCT FROM 'null'::jsonb
           OR cmd->>'kind' IS DISTINCT FROM 'group.metadata.gen1' OR cmd->>'mode' IS DISTINCT FROM 'authorize'
           OR cmd->'seat' IS DISTINCT FROM seat OR cmd->'actor' IS DISTINCT FROM actor
           OR cmd->>'id' IS DISTINCT FROM p_group OR cmd->'old'->>'account_id' IS DISTINCT FROM p_account
           OR kaname.authority_role_actor_pair_ready_v1((cmd->>'runtime')::oid,cmd->>'login') IS DISTINCT FROM true
           OR NOT coalesce(p_at>(program->>'staged_decision_at')::timestamptz,false) THEN
            RAISE EXCEPTION 'Group command changed' USING ERRCODE='42501',CONSTRAINT='group_operation_target';
        END IF;
    END IF;
    -- Both IDs fit a one-byte protobuf length. Bind exactly the admitted
    -- Group and Account, including their generation at admission.
    metadata:=set_byte(decode('0a00','hex'),1,octet_length(p_group))||convert_to(p_group,'UTF8')
           ||set_byte(decode('1200','hex'),1,octet_length(p_account))||convert_to(p_account,'UTF8');
    SELECT a.execution_login INTO execution FROM ONLY kaname.operations o
     JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id AND a.issued_at=o.created_at
       AND a.principal_type=o.principal_type AND a.principal_id=o.principal_id AND a.metadata_type=o.metadata_type
     JOIN kaname.operation_live_target('iam.group',p_group) t
       ON t.generation=a.target_generation AND t.account_id=a.account_id AND t.account_generation=a.account_generation
      AND t.project_id IS NOT DISTINCT FROM a.project_id AND t.project_generation IS NOT DISTINCT FROM a.project_generation
     WHERE o.id=p_op AND NOT o.done AND o.principal_type=p_type AND o.principal_id=p_actor
       AND o.response_type IS NULL AND o.error_code IS NULL AND o.metadata_type=kind AND o.metadata_data=metadata
       AND a.target_type='iam.group' AND a.target_id=p_group AND a.account_id=p_account AND NOT a.proposed AND NOT a.mirror
     FOR UPDATE OF o NOWAIT FOR SHARE OF a NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Group admission changed' USING ERRCODE='42501',CONSTRAINT='group_operation_conflict';
    END IF;
    IF (execution IS NULL) IS DISTINCT FROM (p_sid='') OR (p_sid='' AND p_issuance<>'')
       OR (p_sid<>'' AND (p_type<>'user'
           OR kaname.operation_hold_login(p_op,p_actor,p_sid,p_issuance,p_account) IS DISTINCT FROM true)) THEN
        RAISE EXCEPTION 'Group login unavailable' USING ERRCODE='42501',CONSTRAINT='group_operation_login';
    END IF;
    IF p_protected THEN
        updated_row:=kaname.authority_group_gen1_protected_write_v1(p_group,p_at);
    ELSE
        updated_row:=kaname.authority_group_gen1_metadata_execute_v1(actor,p_at);
    END IF;
    SELECT g.* INTO STRICT row_after FROM ONLY kaname.groups g WHERE g.id=p_group AND g.account_id=p_account;
    IF to_jsonb(row_after) IS DISTINCT FROM updated_row THEN
        RAISE EXCEPTION 'Group result changed' USING ERRCODE='42501',CONSTRAINT='group_operation_target';
    END IF;
    result_bytes:=kaname_history.group_operation_result(row_after);
    moment:=clock_timestamp();
    IF p_sid<>'' AND (kaname.operation_session_stamp(p_op,p_actor,p_sid,p_issuance,p_account) IS DISTINCT FROM execution
        OR NOT EXISTS (SELECT FROM ONLY kaname.human_sessions s WHERE s.id=p_sid AND s.user_id=p_actor AND s.expires_at>moment)
        OR (p_issuance<>'' AND NOT EXISTS (SELECT FROM ONLY kaname.access_tokens t
             WHERE t.jti=p_issuance AND t.family_live AND t.expires_at>moment))) THEN
        RAISE EXCEPTION 'Group login unavailable' USING ERRCODE='42501',CONSTRAINT='group_operation_login';
    END IF;
    UPDATE ONLY kaname.operations o SET done=true,modified_at=moment,
        response_type='type.googleapis.com/kaname.cloud.iam.v1.Group',response_data=result_bytes
     WHERE o.id=p_op AND NOT o.done AND o.error_code IS NULL AND o.response_type IS NULL
       AND o.metadata_type=kind AND o.metadata_data=metadata AND o.principal_type=p_type AND o.principal_id=p_actor;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Group completion changed' USING ERRCODE='42501',CONSTRAINT='group_operation_conflict';
    END IF;
    RETURN jsonb_build_object('group',updated_row,'response',encode(result_bytes,'base64'));
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE recipient record;
BEGIN
    FOR recipient IN SELECT f.oid::regprocedure AS port,a.grantee,r.rolname FROM pg_proc f
      CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
      LEFT JOIN pg_roles r ON r.oid=a.grantee
      WHERE f.oid='kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)'::regprocedure
        AND a.grantee<>f.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',recipient.port,
            CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
    END LOOP;
END $acl$;
-- +goose StatementEnd

-- Keep the participant's finite list of ports in the Group installer.
-- The two matches update both its ACL cleanup and its EXECUTE grant.
-- +goose StatementBegin
DO $installer$
DECLARE
    installer regprocedure:='kaname.authority_group_gen1_metadata_install_v1()'::regprocedure;
    src text;
    definition text;
    needle constant text := $edit$'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure$edit$;
    replacement constant text := $edit$'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure,
        'kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)'::regprocedure$edit$;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT p.prosrc, pg_get_functiondef(p.oid) INTO STRICT src,definition FROM pg_proc p
     WHERE p.oid=installer AND p.proowner=current_user::regrole AND NOT p.prosecdef;
    IF encode(sha256(convert_to(src,'UTF8')),'hex')<>'0e148361954c9ed89dffdeec1ef05aa43b407a40ede094aa37be155b08cacd44'
       OR encode(sha256(convert_to(replace(src,needle,replacement),'UTF8')),'hex')<>'28b96fc372d956530adb2eb5f9bcbacd90921b1b9f41af2c93e09bf006ed75d1' THEN
        RAISE EXCEPTION 'Unexpected Group installer' USING ERRCODE='42501';
    END IF;
    EXECUTE replace(definition,needle,replacement);
END $installer$;
-- +goose StatementEnd

-- Only an already installed Group writer receives the additional port
-- under the same owner check.
-- +goose StatementBegin
DO $existing$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login s
        JOIN pg_roles r ON (r.oid,r.rolname)=(s.role_oid,s.role_name)
        WHERE s.singleton AND has_function_privilege(r.oid,
          'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)','EXECUTE')) THEN
        PERFORM kaname.authority_group_gen1_metadata_install_v1();
    END IF;
END $existing$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $installer$
DECLARE
    installer regprocedure:='kaname.authority_group_gen1_metadata_install_v1()'::regprocedure;
    src text;
    definition text;
    needle constant text := $edit$'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure,
        'kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)'::regprocedure$edit$;
    replacement constant text := $edit$'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure$edit$;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT p.prosrc, pg_get_functiondef(p.oid) INTO STRICT src,definition FROM pg_proc p
     WHERE p.oid=installer AND p.proowner=current_user::regrole AND NOT p.prosecdef;
    IF encode(sha256(convert_to(src,'UTF8')),'hex')<>'28b96fc372d956530adb2eb5f9bcbacd90921b1b9f41af2c93e09bf006ed75d1'
       OR encode(sha256(convert_to(replace(src,needle,replacement),'UTF8')),'hex')<>'0e148361954c9ed89dffdeec1ef05aa43b407a40ede094aa37be155b08cacd44' THEN
        RAISE EXCEPTION 'Unexpected Group installer' USING ERRCODE='42501';
    END IF;
    EXECUTE replace(definition,needle,replacement);
END $installer$;
-- +goose StatementEnd
DROP FUNCTION kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean);
