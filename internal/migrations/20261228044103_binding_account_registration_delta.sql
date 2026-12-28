-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- The original owner compiler proves the complete census and all its sources.
-- A direct account census selects new candidates only in its own account,
-- even when some commands require global publication. Direct project grants
-- still use the global census and its deferred continuation for new foreign
-- candidates. Sealed registrations never add mirror rows to either scope.
CREATE FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v1(p_input jsonb,p_accounts text[],p_epochs jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(logical_rows integer,logical_reads integer,delta_ready boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE
    binding text:=p_input->>'binding';
    invoker oid;
    owner record;
    used record;
    dependency_keys jsonb;
    extra_rows integer;
BEGIN
    IF p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096 THEN
        RAISE EXCEPTION 'account binding delta capture read budget exceeded' USING ERRCODE='54000';
    END IF;
    SELECT oid INTO STRICT invoker FROM pg_roles WHERE rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
    IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','EXECUTE') THEN
        RAISE EXCEPTION 'account binding delta requires original compiler privilege' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT used FROM kaname.authority_binding_stage_sequence_capture_v3(p_input,p_accounts,p_epochs,p_rows,p_reads-1);
    IF p_reads-used.logical_reads<3
       OR jsonb_array_length(p_input->'sources')+jsonb_array_length(p_input->'coordinates')
          +coalesce(cardinality(p_accounts),0)+37>p_rows-used.logical_rows
       OR EXISTS(SELECT FROM jsonb_array_elements(p_input->'sources') s
                 WHERE (s->>'kind')::integer NOT IN (1,2,3,4,8,9,10,11,12,13,21,22,23,30,31)) THEN
        RETURN QUERY SELECT used.logical_rows,used.logical_reads+1,false;
        RETURN;
    END IF;
    SELECT b.scope,b.resource_id,b.role_id,b.subject_id,p.account_id INTO owner
    FROM ONLY kaname.access_bindings b
    LEFT JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
    LEFT JOIN ONLY kaname.projects p ON b.scope=3 AND p.id=b.resource_id
    WHERE b.id=binding AND b.status='ACTIVE' AND b.delegation_id IS NULL AND (b.role_id IS NULL OR r.id IS NOT NULL)
      AND ((b.scope=2 AND b.resource_type='account'
            AND coalesce(nullif(b.target->'resources','null'::jsonb),'[]'::jsonb)='[]'::jsonb
            AND (p_accounts IS NULL OR b.resource_id=ANY(p_accounts)))
           OR (b.scope=3 AND b.resource_type='project' AND p.account_id IS NOT NULL AND r.id IS NOT NULL
               AND p_accounts IS NULL AND b.target='{"allInScope":true}'::jsonb))
      AND NOT EXISTS(SELECT FROM ONLY kaname.role_rule_selectors rules
                     WHERE rules.role_id=b.role_id AND (rules.arm<>'anchor' OR rules.container_type IS NOT NULL))
      AND NOT EXISTS(SELECT FROM jsonb_array_elements(r.rules) authored
                     WHERE coalesce(nullif(authored->'children','null'::jsonb),'[]'::jsonb)<>'[]'::jsonb);
    IF NOT FOUND THEN
        RETURN QUERY SELECT used.logical_rows,used.logical_reads+2,false;
        RETURN;
    END IF;
    SELECT jsonb_object_agg(k,true),count(*)::integer INTO dependency_keys,extra_rows FROM (
        SELECT s->>'id' AS k FROM jsonb_array_elements(p_input->'sources') s
        UNION ALL SELECT c->>'id' FROM jsonb_array_elements(p_input->'coordinates') c
        UNION ALL SELECT unnest(ARRAY[owner.resource_id,owner.role_id,owner.subject_id,owner.account_id,binding])
        UNION ALL SELECT unnest(p_accounts)
        UNION ALL SELECT subject_id FROM ONLY kaname.access_binding_subjects WHERE binding_id=binding
    ) keys WHERE coalesce(k,'')<>'';
    IF extra_rows>p_rows-used.logical_rows THEN
        RAISE EXCEPTION 'account binding delta dependency budget exceeded' USING ERRCODE='54000';
    END IF;
    IF owner.scope=3 THEN
        ALTER TABLE pg_temp.kaname_binding_sequence_snapshot ADD COLUMN delta_keys jsonb;
        UPDATE pg_temp.kaname_binding_sequence_snapshot SET delta_keys=dependency_keys WHERE singleton;
    ELSE
        ALTER TABLE pg_temp.kaname_binding_sequence_snapshot ADD COLUMN account_delta_keys jsonb;
        UPDATE pg_temp.kaname_binding_sequence_snapshot SET account_delta_keys=dependency_keys,
            mirror=CASE WHEN mirror IS NULL THEN NULL ELSE mirror||jsonb_build_object(
                'budget_rows',p_rows-used.logical_rows-extra_rows,'budget_reads',p_reads-used.logical_reads-3) END
        WHERE singleton;
    END IF;
    RETURN QUERY SELECT used.logical_rows+extra_rows,used.logical_reads+3,true;
END;
$capture$;

-- This is an observation of committed epochs. The existing signed epoch
-- lock compares that exact vector again after acquiring policy and binding
-- locks in their original order. A writer in the gap can only cause a retry.
CREATE FUNCTION kaname.authority_binding_stage_rebase_account_delta_v1(p_binding text,p_accounts text[],p_expected jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $rebase$
DECLARE
    proof jsonb;
    snapshot jsonb;
    actual jsonb;
    old_revision bigint;
    new_revision bigint;
    intervals integer:=0;
    scopes integer:=0;
    account_bumps numeric;
    covered boolean;
    read_cost integer:=7;
    observed_rows constant integer:=1+coalesce(cardinality(p_accounts),0);
    range_reads constant integer:=3;
BEGIN
    IF current_setting('transaction_isolation')<>'read committed' OR coalesce(p_binding,'')=''
       OR p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'invalid account binding registration rebase' USING ERRCODE='42501';
    END IF;
    IF p_reads<read_cost OR p_rows<observed_rows THEN
        RAISE EXCEPTION 'account binding registration rebase budget exceeded' USING ERRCODE='54000';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR NOT has_function_privilege((proof->>'invoker_oid')::oid,
            'kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)','EXECUTE')
       OR (p_accounts IS NULL AND proof->>'mode' IS DISTINCT FROM 'global')
       OR (p_accounts IS NOT NULL AND (proof->>'mode' IS DISTINCT FROM 'accounts' OR proof->'accounts' IS DISTINCT FROM to_jsonb(p_accounts))) THEN
        RAISE EXCEPTION 'account binding rebase requires the signed participant scope' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    IF snapshot->>'binding_id' IS DISTINCT FROM p_binding OR snapshot->'accounts' IS DISTINCT FROM coalesce(to_jsonb(p_accounts),'null'::jsonb)
       OR jsonb_typeof(snapshot->'account_delta_keys') IS DISTINCT FROM 'object'
       OR snapshot->>'consumed' IS DISTINCT FROM 'false' OR snapshot->'epochs' IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'account binding rebase requires its original owner snapshot' USING ERRCODE='42501';
    END IF;
    actual:=kaname.authority_binding_epoch_read(p_accounts);
    IF actual IS DISTINCT FROM p_expected THEN
        old_revision:=(p_expected->>'')::bigint;
        new_revision:=(actual->>'')::bigint;
        read_cost:=read_cost+range_reads;
        IF p_reads<read_cost THEN
            RAISE EXCEPTION 'account binding registration rebase read budget exceeded' USING ERRCODE='54000';
        END IF;
        IF actual->'$generation' IS DISTINCT FROM p_expected->'$generation' OR new_revision<=old_revision
           OR (p_accounts IS NOT NULL AND actual-'' IS DISTINCT FROM p_expected-'') THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        IF NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE c.oid='kaname_reconcile.binding_registration_delta'::regclass
           AND c.relowner=current_user::regrole AND n.nspowner=c.relowner
           AND c.relkind='r' AND c.relpersistence='p'
           AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
           AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
           AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
           AND NOT EXISTS(SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) a
                          WHERE col.attrelid=c.oid AND a.grantee<>c.relowner)) THEN
            RAISE EXCEPTION 'account binding registration history is untrusted' USING ERRCODE='42501';
        END IF;
        WITH bounded AS MATERIALIZED (
            SELECT d.previous_revision,d.revision,d.keys,d.account_revision,d.account_generation
            FROM ONLY kaname_reconcile.binding_registration_delta d WHERE d.generation=actual->>'$generation'
              AND d.previous_revision>=old_revision AND d.revision<=new_revision
            ORDER BY d.previous_revision LIMIT p_rows-observed_rows+1
        ), ordered AS (
            SELECT b.*,lag(b.revision,1,old_revision) OVER (ORDER BY b.previous_revision) AS predecessor
            FROM bounded b
        )
        SELECT count(*)::integer,count(e.scope)::integer,coalesce(sum(d.account_revision),0),
               bool_and(d.predecessor=d.previous_revision AND NOT ((snapshot->'account_delta_keys') ?| d.keys)
                       AND (p_accounts IS NOT NULL OR (d.account_revision,d.account_generation) IS NOT DISTINCT FROM (e.revision,e.generation)))
               AND max(d.revision)=new_revision AND count(DISTINCT d.keys[2])=count(*)
        INTO intervals,scopes,account_bumps,covered
        FROM ordered d LEFT JOIN ONLY kaname.authority_binding_epoch e ON p_accounts IS NULL AND e.scope=d.keys[2];
        IF intervals+scopes+observed_rows>p_rows THEN
            RAISE EXCEPTION 'account binding registration rebase row budget exceeded' USING ERRCODE='54000';
        END IF;
        IF covered IS DISTINCT FROM true OR (p_accounts IS NULL AND (
            (actual->>'$count')::bigint-(p_expected->>'$count')::bigint IS DISTINCT FROM scopes::bigint
            OR (actual->>'$sum')::numeric-(p_expected->>'$sum')::numeric
                IS DISTINCT FROM (new_revision-old_revision)::numeric+account_bumps)) THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
    END IF;
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET epochs=actual,
        mirror=CASE WHEN mirror IS NULL THEN NULL ELSE mirror||jsonb_build_object(
            'budget_rows',p_rows-intervals-scopes-observed_rows,'budget_reads',p_reads-read_cost) END
    WHERE singleton;
    RETURN QUERY SELECT actual,intervals+scopes+observed_rows,read_cost;
END;
$rebase$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer);
DROP FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer);
