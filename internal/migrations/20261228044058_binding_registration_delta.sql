-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Ordinary runtime enrollment grants reads across the main application
-- schema. This history belongs to the same owner in a separate schema.
CREATE SCHEMA kaname_reconcile;
REVOKE ALL ON SCHEMA kaname_reconcile FROM PUBLIC;

-- Each interval certifies a committed ROOT advance from the sealed
-- fresh-registration program. Overwriting history can only cause a retry.
CREATE TABLE kaname_reconcile.binding_registration_delta (
    slot integer PRIMARY KEY CHECK(slot BETWEEN 0 AND 4095),
    generation text NOT NULL,
    previous_revision bigint NOT NULL CHECK(previous_revision>=0),
    revision bigint NOT NULL CHECK(revision>previous_revision),
    keys text[] NOT NULL CHECK(cardinality(keys)=5),
    account_revision bigint CHECK(account_revision>0),
    account_generation text,
    CHECK((account_revision IS NULL)=(account_generation IS NULL)),
    UNIQUE(generation,previous_revision)
);
REVOKE ALL ON kaname_reconcile.binding_registration_delta FROM PUBLIC;

-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE n.oid='kaname_reconcile'::regnamespace AND a.grantee<>n.nspowner
    LOOP
        EXECUTE format('REVOKE ALL ON SCHEMA kaname_reconcile FROM %I CASCADE',grantee);
    END LOOP;
    FOR grantee IN SELECT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='kaname_reconcile.binding_registration_delta'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON kaname_reconcile.binding_registration_delta FROM %I CASCADE',grantee);
    END LOOP;
END;
$acl$;

CREATE FUNCTION kaname._authority_binding_record_registration_delta_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $record$
DECLARE
    held jsonb;
    intent jsonb;
    created_keys text[];
    created_account_revision bigint;
    created_account_generation text;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.authority_binding_epoch'::regclass OR TG_WHEN<>'AFTER'
       OR TG_LEVEL<>'ROW' OR TG_OP<>'UPDATE' THEN
        RAISE EXCEPTION 'invalid binding registration delta trigger' USING ERRCODE='42501';
    END IF;
    IF NEW.scope<>'' OR OLD.scope<>'' OR NEW.generation IS DISTINCT FROM OLD.generation
       OR NEW.revision<=OLD.revision OR pg_trigger_depth()<2
       OR to_regclass('pg_temp.kaname_parallel_registration') IS NULL THEN
        RETURN NULL;
    END IF;
    held:=kaname._authority_parallel_registration_state_v1();
    intent:=held->'intent';
    IF held->'finished' IS DISTINCT FROM 'true'::jsonb OR intent->'Fresh' IS DISTINCT FROM 'true'::jsonb
       OR (held->>'binding_root_bumps')::bigint IS DISTINCT FROM NEW.revision-OLD.revision THEN
        RETURN NULL;
    END IF;
    created_keys:=ARRAY[intent->>'UserID',intent->>'AccountID',intent->>'ProjectID',
                        intent->>'OwnerBindingID',intent->>'ProjectBindingID'];
    IF EXISTS(SELECT FROM unnest(created_keys) k WHERE coalesce(k,'')='')
       OR (SELECT count(DISTINCT k COLLATE "C") FROM unnest(created_keys) k)<>5 THEN
        RAISE EXCEPTION 'sealed fresh registration has invalid delta keys' USING ERRCODE='42501';
    END IF;
    -- The epoch of the new account is optional. If present, its immutable
    -- generation must be from this same registration, even if it was bumped
    -- several times by the other inserts in the sealed program.
    SELECT e.revision,e.generation INTO created_account_revision,created_account_generation
    FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=created_keys[2];
    IF FOUND AND created_account_generation IS DISTINCT FROM pg_current_xact_id()::text THEN
        RETURN NULL;
    END IF;
    INSERT INTO kaname_reconcile.binding_registration_delta(slot,generation,previous_revision,revision,keys,account_revision,account_generation)
    VALUES(mod(NEW.revision,4096)::integer,NEW.generation,OLD.revision,NEW.revision,created_keys,
           created_account_revision,created_account_generation)
    ON CONFLICT(slot) DO UPDATE SET generation=excluded.generation,previous_revision=excluded.previous_revision,
        revision=excluded.revision,keys=excluded.keys,account_revision=excluded.account_revision,
        account_generation=excluded.account_generation;
    RETURN NULL;
END;
$record$;
REVOKE ALL ON FUNCTION kaname._authority_binding_record_registration_delta_v1() FROM PUBLIC;
DO $acl$
DECLARE grantee name;
BEGIN
    FOR grantee IN SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid='kaname._authority_binding_record_registration_delta_v1()'::regprocedure
        AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_binding_record_registration_delta_v1() FROM %I',grantee);
    END LOOP;
END;
$acl$;
CREATE TRIGGER binding_registration_delta AFTER UPDATE OF revision ON kaname.authority_binding_epoch
FOR EACH ROW EXECUTE FUNCTION kaname._authority_binding_record_registration_delta_v1();
-- +goose StatementEnd

-- +goose StatementBegin
-- Derive dependency keys from the same input the full owner compiler
-- verifies. A second, caller-supplied census cannot reduce this set.
CREATE FUNCTION kaname.authority_binding_stage_capture_delta_v1(p_input jsonb,p_accounts text[],p_epochs jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(logical_rows integer,logical_reads integer,delta_ready boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE
    binding text:=p_input->>'binding';
    invoker oid;
    owner record;
    used record;
    dependency_keys jsonb;
    source_types constant text[]:=ARRAY['iam.account','iam.project','iam.role','iam.group','iam.serviceAccount','iam.accessBinding','iam.user'];
    extra_rows integer;
BEGIN
    IF p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096 THEN
        RAISE EXCEPTION 'binding delta capture read budget exceeded' USING ERRCODE='54000';
    END IF;
    SELECT oid INTO STRICT invoker FROM pg_roles WHERE rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
    IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','EXECUTE') THEN
        RAISE EXCEPTION 'binding delta capture requires original compiler privilege' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT used FROM kaname.authority_binding_stage_sequence_capture_v3(p_input,p_accounts,p_epochs,p_rows,p_reads-1);
    IF p_accounts IS NOT NULL OR p_reads-used.logical_reads<3
       OR jsonb_array_length(p_input->'sources')+jsonb_array_length(p_input->'coordinates')+5>p_rows-used.logical_rows
       OR EXISTS(SELECT FROM jsonb_array_elements(p_input->'coordinates') c WHERE NOT (c->>'type'=ANY(source_types)))
       OR EXISTS(SELECT FROM jsonb_array_elements(p_input->'sources') s
                 WHERE (s->>'kind')::integer NOT IN (1,8,9,10,11,12,13,21,22,30,31)
                    OR ((s->>'kind')::integer IN (21,22) AND s->>'type'<>'iam.group')) THEN
        RETURN QUERY SELECT used.logical_rows,used.logical_reads+1,false;
        RETURN;
    END IF;
    -- Direct ordinary project anchor. Nested, delegated and object-specific
    -- effects continue to require the exact old epoch.
    SELECT b.resource_id,b.role_id,b.subject_id,p.account_id INTO owner
    FROM ONLY kaname.access_bindings b
    JOIN ONLY kaname.projects p ON p.id=b.resource_id
    JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.live
    WHERE b.id=binding AND b.scope=3 AND b.resource_type='project' AND b.status='ACTIVE'
      AND b.target='{"allInScope":true}'::jsonb AND b.delegation_id IS NULL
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
        UNION ALL SELECT subject_id FROM ONLY kaname.access_binding_subjects WHERE binding_id=binding
    ) keys WHERE coalesce(k,'')<>'';
    IF extra_rows>p_rows-used.logical_rows THEN
        RAISE EXCEPTION 'binding delta dependency budget exceeded' USING ERRCODE='54000';
    END IF;
    ALTER TABLE pg_temp.kaname_binding_sequence_snapshot ADD COLUMN delta_keys jsonb;
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET delta_keys=dependency_keys WHERE singleton;
    RETURN QUERY SELECT used.logical_rows+extra_rows,used.logical_reads+3,true;
END;
$capture$;

CREATE FUNCTION kaname.authority_binding_stage_rebase_delta_v1(p_binding text,p_expected jsonb,p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $rebase$
DECLARE
    proof jsonb;
    snapshot jsonb;
    actual jsonb;
    old_revision bigint;
    new_revision bigint;
    intervals integer;
    scopes integer;
    account_bumps numeric;
    covered boolean;
    read_cost constant integer:=8;
    range_reads constant integer:=3;
    follow_reads constant integer:=4;
    follow_rows constant integer:=3;
BEGIN
    IF current_setting('transaction_isolation')<>'read committed' OR coalesce(p_binding,'')=''
       OR p_token IS NULL OR p_generation IS NULL OR p_generation<=0
       OR p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'invalid binding registration rebase' USING ERRCODE='42501';
    END IF;
    IF p_reads<read_cost THEN
        RAISE EXCEPTION 'binding registration rebase read budget exceeded' USING ERRCODE='54000';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR NOT has_function_privilege((proof->>'invoker_oid')::oid,
            'kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)','EXECUTE') THEN
        RAISE EXCEPTION 'binding registration rebase requires signed global participant' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    IF snapshot->>'binding_id' IS DISTINCT FROM p_binding OR snapshot->'accounts' IS DISTINCT FROM 'null'::jsonb
       OR jsonb_typeof(snapshot->'delta_keys') IS DISTINCT FROM 'object'
       OR snapshot->>'consumed' IS DISTINCT FROM 'false' OR snapshot->'epochs' IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'binding registration rebase requires its original owner snapshot' USING ERRCODE='42501';
    END IF;
    BEGIN
        PERFORM FROM kaname.authority_binding_epoch WHERE scope='' FOR UPDATE NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001'; END IF;
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END;
    actual:=kaname.authority_binding_epoch_read(NULL::text[]);
    IF actual IS NOT DISTINCT FROM p_expected THEN
        RETURN QUERY SELECT actual,0,read_cost;
        RETURN;
    END IF;
    old_revision:=(p_expected->>'')::bigint;
    new_revision:=(actual->>'')::bigint;
    IF actual->'$generation' IS DISTINCT FROM p_expected->'$generation' OR new_revision<=old_revision THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END IF;
    IF p_reads<read_cost+range_reads+follow_reads OR p_rows<follow_rows THEN
        RAISE EXCEPTION 'binding follow-on budget exceeded' USING ERRCODE='54000';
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
        RAISE EXCEPTION 'binding registration delta history is untrusted' USING ERRCODE='42501';
    END IF;
    WITH bounded AS MATERIALIZED (
        SELECT d.previous_revision,d.revision,d.keys,d.account_revision,d.account_generation
        FROM ONLY kaname_reconcile.binding_registration_delta d WHERE d.generation=actual->>'$generation'
          AND d.previous_revision>=old_revision AND d.revision<=new_revision
        ORDER BY d.previous_revision LIMIT p_rows-follow_rows+1
    ), ordered AS (
        SELECT b.*,lag(b.revision,1,old_revision) OVER (ORDER BY b.previous_revision) AS predecessor
        FROM bounded b
    )
    SELECT count(*)::integer,count(e.scope)::integer,coalesce(sum(d.account_revision),0),
           bool_and(d.predecessor=d.previous_revision AND NOT ((snapshot->'delta_keys') ?| d.keys)
                    AND (d.account_revision,d.account_generation) IS NOT DISTINCT FROM (e.revision,e.generation))
           AND max(d.revision)=new_revision AND count(DISTINCT d.keys[2])=count(*)
    INTO intervals,scopes,account_bumps,covered
    FROM ordered d LEFT JOIN ONLY kaname.authority_binding_epoch e ON e.scope=d.keys[2];
    IF intervals+scopes>p_rows-follow_rows THEN
        RAISE EXCEPTION 'binding registration rebase row budget exceeded' USING ERRCODE='54000';
    END IF;
    -- A new account epoch contributes its complete first revision. Scope
    -- epochs are monotone, so even an otherwise unrelated ordinary write
    -- cannot cancel a difference in the exact ROOT, count and sum proof.
    IF covered IS DISTINCT FROM true
       OR (actual->>'$count')::bigint-(p_expected->>'$count')::bigint IS DISTINCT FROM scopes::bigint
       OR (actual->>'$sum')::numeric-(p_expected->>'$sum')::numeric
                IS DISTINCT FROM (new_revision-old_revision)::numeric+account_bumps THEN
        RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
    END IF;
    -- Fresh rows have distinct keys and belong to newly registered scopes.
    -- Their census is owed in a later generation, checked at the same commit.
    PERFORM kaname.authority_binding_require_follow_on_v1(p_binding,p_generation,p_token);
    UPDATE pg_temp.kaname_binding_sequence_snapshot SET epochs=actual WHERE singleton;
    RETURN QUERY SELECT actual,intervals+scopes+follow_rows,read_cost+range_reads+follow_reads;
END;
$rebase$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_rebase_delta_v1(text,jsonb,bigint,uuid,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.authority_binding_stage_rebase_delta_v1(text,jsonb,bigint,uuid,integer,integer);
DROP FUNCTION kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer);
DROP TRIGGER binding_registration_delta ON kaname.authority_binding_epoch;
DROP FUNCTION kaname._authority_binding_record_registration_delta_v1();
DROP TABLE kaname_reconcile.binding_registration_delta;
DROP SCHEMA kaname_reconcile;
