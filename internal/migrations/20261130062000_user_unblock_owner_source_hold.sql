-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_hold_sources_v1(p_nonce uuid,p_target text,
    p_model text,p_catalog text,p_projector text) RETURNS TABLE(scope_evidence jsonb,cutoff timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE
    owner_oid oid:=current_user::regrole; pending_oid oid; proof jsonb; surface regclass;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');
    IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0
       OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('session_replication_role')<>'origin'
       OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=pending_oid AND c.relowner=owner_oid
           AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
           AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules))
       OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
           WHERE c.oid=pending_oid AND a.grantee<>owner_oid)
       OR EXISTS(SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
           WHERE c.attrelid=pending_oid AND a.grantee<>owner_oid) THEN
        RAISE EXCEPTION 'user unblock source hold requires private preparation' USING ERRCODE='42501';
    END IF;

    proof:=kaname.authority_protocol_attestation();
    IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (p_model,p_catalog,p_projector) THEN
        RAISE EXCEPTION 'user unblock source hold requires the signed identity frame' USING ERRCODE='42501';
    END IF;
    SELECT p.evidence INTO scope_evidence FROM ONLY pg_temp.kaname_user_unblock_pending p
        WHERE (p.nonce,p.backend,p.transaction_id,p.invoker,p.identity)=
            (p_nonce,pg_backend_pid(),pg_current_xact_id_if_assigned(),owner_oid,proof)
          AND p.evidence->>'target'=p_target AND p.evidence->>'status'='BLOCKED';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user unblock source hold does not match pending blocked identity' USING ERRCODE='42501';
    END IF;

    -- Stabilize even absent named carriers. The global protocol already fences
    -- participating writers. These owner-probe locks also cover physical inputs
    -- to the shared binding, fold, projection and registration receipt readers.
    FOREACH surface IN ARRAY ARRAY[
        'kaname.access_binding_emitted_tuples'::regclass,'kaname.access_binding_subjects'::regclass,
        'kaname.access_bindings'::regclass,'kaname.authority_access_label_definition'::regclass,
        'kaname.authority_role_access_label_rule'::regclass,
        'kaname.catalog_module'::regclass,'kaname.catalog_resource'::regclass,'kaname.catalog_verb'::regclass,
        'kaname.cluster_admin_grants'::regclass,'kaname.clusters'::regclass,'kaname.group_members'::regclass,
        'kaname.groups'::regclass,'kaname.producer_source_receipt'::regclass,'kaname.projects'::regclass,
        'kaname.public_read_publication'::regclass,'kaname.resource_mirror'::regclass,
        'kaname.resource_parent_edge'::regclass,'kaname.resource_registration_retirement'::regclass,
        'kaname.resource_registration_scope'::regclass,'kaname.role_bind_role_rule'::regclass,
        'kaname.role_create_binding_rule'::regclass,'kaname.role_rule_selectors'::regclass,
        'kaname.role_selector_verbs_pending'::regclass,'kaname.role_verb'::regclass,'kaname.roles'::regclass,
        'kaname.service_accounts'::regclass,'kaname.users'::regclass]
    LOOP
        EXECUTE format('LOCK TABLE ONLY %s IN SHARE MODE',surface);
        IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=surface AND c.relowner=owner_oid
          AND c.relkind='r' AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
          AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))) THEN
            RAISE EXCEPTION 'user unblock source surface changed: %',surface USING ERRCODE='55000';
        END IF;
    END LOOP;
    -- This is the transaction's lower bound to retain expiring candidates. It
    -- supplies no decision time. Use the signed final clock after all source reads.
    cutoff:=transaction_timestamp();
    RETURN NEXT;
END;
$hold$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE
    fn constant regprocedure:='kaname._authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)'::regprocedure;
    item record;
BEGIN
    FOR item IN SELECT a.grantee,r.rolname FROM pg_proc f
        CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_unblock_hold_sources_v1(uuid,text,text,text,text);
