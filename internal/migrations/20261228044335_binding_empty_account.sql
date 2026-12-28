-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md (П2, П3, S10–S12)
-- Проверка неизменности источников между снимком и подтверждением
-- поколения сохраняет общий бюджет обеих фаз и срок владения заявкой.

-- +goose Up
-- Only the function catalog changes. Drain admitted writers without taking
-- table locks that conflict with the binding worker's read-only snapshot.
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);

-- +goose StatementBegin
-- Reuse the full, private RR program and the local RC epoch guard. This
-- routine never grants a command, obtains a new business lock, or writes the
-- receipt. The invoker finalizer below uses the ordinary receipt protocol.
CREATE FUNCTION kaname.authority_binding_verify_empty_account_v1(
    p_binding text,p_accounts text[],p_epochs jsonb,p_generation bigint,p_token uuid,
    p_receipted boolean,p_rows integer,p_reads integer)
RETURNS TABLE(decision_at timestamptz,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $empty$
DECLARE
    proof jsonb;
    snapshot jsonb;
    invoker oid;
    spool oid;
    carrier record;
    lease_deadline timestamptz;
BEGIN
    -- The former empty reservation had a three-read base plus the
    -- eight-read sequence minimum. Its final local recheck needed three.
    logical_rows:=6;
    logical_reads:=8;
    IF p_rows IS NULL OR p_rows NOT BETWEEN logical_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN logical_reads AND 4096
       OR (p_receipted IS FALSE AND (p_rows<14 OR p_reads<18)) THEN
        RAISE EXCEPTION 'empty account binding budget exceeded' USING ERRCODE='54000';
    END IF;

    proof:=kaname.authority_protocol_attestation();
    invoker:=(proof->>'invoker_oid')::oid;
    IF current_setting('transaction_isolation')<>'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'accounts' OR proof->'accounts' IS DISTINCT FROM to_jsonb(p_accounts)
       OR p_accounts IS NULL OR cardinality(p_accounts)<>1 OR array_lower(p_accounts,1)<>1
       OR coalesce(p_accounts[1],'')='' OR coalesce(p_binding,'')=''
       OR p_generation IS NULL OR p_generation<1 OR p_token IS NULL OR p_receipted IS NULL
       OR NOT has_function_privilege(invoker,'kaname.authority_grant_mutation_preflight(text)','EXECUTE')
       OR NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)','EXECUTE')
       OR NOT has_function_privilege(invoker,'kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer)','EXECUTE')
       OR NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_finalize_v3(text)','EXECUTE')
       OR NOT has_function_privilege(invoker,'kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)','EXECUTE') THEN
        RAISE EXCEPTION 'empty account binding requires the original signed participant privileges' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    IF snapshot->>'binding_id' IS DISTINCT FROM p_binding
       OR snapshot->'accounts' IS DISTINCT FROM to_jsonb(p_accounts)
       OR snapshot->'epochs' IS DISTINCT FROM p_epochs
       OR jsonb_typeof(snapshot->'account_delta_keys') IS DISTINCT FROM 'object'
       OR snapshot->>'publication_mvcc' IS NULL
       OR snapshot->'consumed' IS DISTINCT FROM 'false'::jsonb
       OR snapshot->'commands' IS DISTINCT FROM '[]'::jsonb
       OR snapshot->'maximum' IS DISTINCT FROM '[]'::jsonb
       OR snapshot->'mirror' IS DISTINCT FROM 'null'::jsonb
       OR snapshot->'project_graph_custody' IS DISTINCT FROM 'null'::jsonb
       OR snapshot ?| ARRAY['delta_keys','follow_generation','follow_token','follow_xid','rejection_batch','rejection_batch_done']
       OR snapshot->>'local_guard_xid' IS DISTINCT FROM proof->>'transaction_id'
       OR to_regclass('pg_temp.kaname_sequence_expectation') IS NOT NULL
       OR to_regclass('pg_temp.kaname_authority_sequence_program') IS NOT NULL
       OR to_regclass('pg_temp.kaname_authority_sequence_effects') IS NOT NULL THEN
        RAISE EXCEPTION 'empty account binding requires its unconsumed owner program' USING ERRCODE='42501';
    END IF;
    spool:=to_regclass('pg_temp.kaname_binding_stage');
    IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=spool AND c.relnamespace=pg_my_temp_schema()
                  AND c.relowner=invoker AND c.relkind='r' AND c.relpersistence='t'
                  AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
                  AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid)))
       OR EXISTS(SELECT FROM ONLY pg_temp.kaname_binding_stage) THEN
        RAISE EXCEPTION 'empty account binding spool differs from owner program' USING ERRCODE='42501';
    END IF;

    -- These are reads of the held guard and carrier. The first check follows
    -- the carrier, role and child waits. The second follows the queue wait.
    IF kaname._authority_binding_local_epochs_match_v1(snapshot,p_accounts,p_epochs) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END IF;
    SELECT b.status,b.expires_at INTO carrier FROM ONLY kaname.access_bindings b
    WHERE b.id=p_binding AND b.scope=2 AND b.resource_type='account' AND b.resource_id=p_accounts[1]
      AND b.delegation_id IS NULL;
    IF NOT FOUND OR carrier.expires_at IS DISTINCT FROM (snapshot->>'expires_at')::timestamptz THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END IF;
    SELECT w.lease_until INTO lease_deadline FROM ONLY kaname.binding_reconcile_work w
    WHERE w.binding_id=p_binding AND w.lease_token=p_token AND w.lease_generation=p_generation
      AND w.completed<p_generation AND w.requested>=p_generation
      AND (CASE WHEN p_receipted THEN w.applied_generation=p_generation AND w.applied_result='converged'
                     AND w.xmin=mod((proof->>'transaction_id')::numeric,4294967296)::text::xid
                ELSE w.applied_generation IS DISTINCT FROM p_generation END);
    decision_at:=clock_timestamp();
    IF lease_deadline IS NULL OR lease_deadline<=decision_at THEN
        RAISE EXCEPTION 'binding verification lost its lease'
            USING ERRCODE='40001',CONSTRAINT='kaname_binding_verification_lease_v1';
    END IF;
    IF p_receipted THEN
        IF carrier.status IS DISTINCT FROM 'ACTIVE'
           OR (carrier.expires_at IS NOT NULL AND carrier.expires_at<=decision_at) THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        UPDATE ONLY pg_temp.kaname_binding_sequence_snapshot SET consumed=true WHERE singleton;
    ELSE
        UPDATE ONLY pg_temp.kaname_authority_attestation
        SET decision_at=authority_binding_verify_empty_account_v1.decision_at;
    END IF;
    RETURN NEXT;
END;
$empty$;

-- The last business row lock, post-wait deadline, receipt and owner check
-- belong to one statement. A failed owner check rolls back the receipt even
-- when the caller catches that statement's error in a savepoint.
CREATE FUNCTION kaname.authority_binding_finalize_empty_account_v1(
    p_binding text,p_accounts text[],p_epochs jsonb,p_generation bigint,p_token uuid,
    p_rows integer,p_reads integer)
RETURNS TABLE(decision_at timestamptz,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $finish$
DECLARE
    lease_deadline timestamptz;
    receipt_at timestamptz;
    affected bigint;
    verified record;
BEGIN
    IF p_rows IS NULL OR p_rows NOT BETWEEN 8 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 10 AND 4096 THEN
        RAISE EXCEPTION 'empty account binding receipt budget exceeded' USING ERRCODE='54000';
    END IF;
    SELECT w.lease_until INTO lease_deadline FROM ONLY kaname.binding_reconcile_work w
    WHERE w.binding_id=p_binding AND w.lease_token=p_token AND w.lease_generation=p_generation
      AND w.completed<p_generation AND w.requested>=p_generation FOR UPDATE;
    receipt_at:=clock_timestamp();
    IF lease_deadline IS NULL OR lease_deadline<=receipt_at THEN
        RAISE EXCEPTION 'binding verification lost its lease'
            USING ERRCODE='40001',CONSTRAINT='kaname_binding_verification_lease_v1';
    END IF;

    UPDATE ONLY kaname.binding_reconcile_work w
    SET applied_generation=p_generation,applied_result='converged'
    WHERE w.binding_id=p_binding AND w.lease_token=p_token AND w.lease_generation=p_generation
      AND w.completed<p_generation AND w.requested>=p_generation
      AND w.lease_until>clock_timestamp()
      AND w.applied_generation IS DISTINCT FROM p_generation;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN
        RAISE EXCEPTION 'binding verification lost its lease'
            USING ERRCODE='40001',CONSTRAINT='kaname_binding_verification_lease_v1';
    END IF;
    SELECT v.* INTO STRICT verified FROM kaname.authority_binding_verify_empty_account_v1(
        p_binding,p_accounts,p_epochs,p_generation,p_token,true,p_rows-2,p_reads-2) v;
    RETURN QUERY SELECT verified.decision_at,verified.logical_rows+2,verified.logical_reads+2;
END;
$finish$;

-- Normalize inherited default privileges. This entry protects its own
-- original-profile checks and conveys no new table or sequence grants.
DO $acl$
DECLARE
    grantee record;
BEGIN
    FOR grantee IN SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer)'::regprocedure,
                        'kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer)'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',grantee.fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$acl$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);
DROP FUNCTION kaname.authority_binding_finalize_empty_account_v1(text,text[],jsonb,bigint,uuid,integer,integer);
DROP FUNCTION kaname.authority_binding_verify_empty_account_v1(text,text[],jsonb,bigint,uuid,boolean,integer,integer);
