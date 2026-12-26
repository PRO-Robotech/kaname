-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Keep the old root row and its lock compatibility for adjacent versions.
-- The narrow apply shares only this private fence with ordinary ROOT changes.
CREATE TABLE kaname_reconcile.binding_ordinary_root_epoch (
    singleton boolean PRIMARY KEY CHECK(singleton),
    revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0)
);
INSERT INTO kaname_reconcile.binding_ordinary_root_epoch(singleton) VALUES(true);

-- +goose StatementBegin
-- Preserve the legacy root revision, including every registration interval.
-- Only the sealed registration flush skips the ordinary epoch.
CREATE FUNCTION kaname._authority_binding_root_update_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $root$
DECLARE
    registration jsonb;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.authority_binding_epoch'::regclass
       OR TG_WHEN<>'BEFORE' OR TG_LEVEL<>'ROW' OR TG_OP<>'UPDATE' THEN
        RAISE EXCEPTION 'invalid binding root trigger' USING ERRCODE='42501';
    END IF;
    IF OLD.scope<>'' AND NEW.scope<>'' THEN RETURN NEW; END IF;
    IF OLD.scope<>'' OR NEW.scope<>'' THEN
        RAISE EXCEPTION 'invalid binding root update' USING ERRCODE='42501';
    END IF;
    IF pg_trigger_depth()=2 AND NEW.generation=OLD.generation
       AND to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL THEN
        registration:=kaname._authority_parallel_registration_state_v1();
        IF registration->'finished'='true'::jsonb AND registration#>'{intent,Fresh}'='true'::jsonb
           AND (registration->>'binding_root_bumps')::bigint=NEW.revision-OLD.revision
           AND NEW.revision>OLD.revision THEN
            RETURN NEW;
        END IF;
    END IF;

    -- Take the separate ordinary fence before a new root version is visible.
    -- A conflicting change aborts while retaining the old writers' ability
    -- to hold KEY SHARE on the original root with no new conflict.
    PERFORM e.singleton FROM ONLY kaname_reconcile.binding_ordinary_root_epoch e
    WHERE e.singleton FOR NO KEY UPDATE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION 'ordinary binding root is absent' USING ERRCODE='40001'; END IF;
    UPDATE ONLY kaname_reconcile.binding_ordinary_root_epoch SET revision=revision+1 WHERE singleton;
    RETURN NEW;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
END;
$root$;

CREATE TRIGGER binding_ordinary_root_update BEFORE UPDATE ON kaname.authority_binding_epoch
FOR EACH ROW EXECUTE FUNCTION kaname._authority_binding_root_update_v1();
ALTER TABLE kaname.authority_binding_epoch ENABLE ALWAYS TRIGGER binding_ordinary_root_update;

CREATE FUNCTION kaname._authority_binding_local_epochs_match_v1(p_snapshot jsonb,p_accounts text[],p_expected jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $match$
    SELECT p_snapshot->>'local_guard_xid'=pg_current_xact_id_if_assigned()::text
       AND p_snapshot->'accounts'=to_jsonb(p_accounts)
       AND p_snapshot->'epochs'=p_expected
       AND (p_snapshot->>'local_guard_revision')::bigint=e.revision
       AND kaname.authority_binding_epoch_read(p_accounts)-''=p_expected-''
    FROM ONLY kaname_reconcile.binding_ordinary_root_epoch e WHERE e.singleton
$match$;

CREATE FUNCTION kaname.authority_binding_local_epoch_lock_v1(p_accounts text[],p_expected jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(decision_at timestamptz,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $lock$
DECLARE
    proof jsonb:=kaname.authority_protocol_attestation();
    snapshot jsonb;
    normal_revision bigint;
    actual jsonb;
    point_keys integer[];
    point_key integer;
    remaining_rows integer;
    remaining_reads integer;
BEGIN
    IF current_setting('transaction_isolation')<>'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'accounts' OR proof->'accounts' IS DISTINCT FROM to_jsonb(p_accounts)
       OR NOT has_function_privilege((proof->>'invoker_oid')::oid,'kaname.authority_binding_epoch_lock(text[],jsonb)','EXECUTE')
       OR p_accounts IS NULL OR cardinality(p_accounts)=0
       OR EXISTS(SELECT FROM unnest(p_accounts) a WHERE a IS NULL OR a='')
       OR p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096 THEN
        RAISE EXCEPTION 'local binding epoch requires the signed account participant' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    IF snapshot->'accounts' IS DISTINCT FROM to_jsonb(p_accounts) OR snapshot->'epochs' IS DISTINCT FROM p_expected
       OR jsonb_typeof(snapshot->'account_delta_keys') IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'local binding epoch requires its owner-verified account census' USING ERRCODE='42501';
    END IF;

    IF NOT (snapshot ? 'local_guard_xid') THEN
        IF snapshot->'consumed' IS DISTINCT FROM 'false'::jsonb THEN
            RAISE EXCEPTION 'local binding epoch must be acquired before preparing writes' USING ERRCODE='42501';
        END IF;

        -- Match the same keys that the sealed interval records. The four
        -- forms and advisory namespace are those taken by registration.
        -- No producer can add a previously absent matching point behind us.
        WITH points AS (
            SELECT CASE
                WHEN identifier COLLATE "C" ~ '^usr[0123456789abcdefghjkmnpqrstvwxyz]{17}$' THEN 'user:'||identifier
                WHEN kaname.account_id_has_generator_form(identifier) THEN 'account:'||identifier
                WHEN identifier COLLATE "C" ~ '^prj[0123456789abcdefghjkmnpqrstvwxyz]{17}$' THEN 'project:'||identifier
                WHEN identifier COLLATE "C" ~ '^acb[0123456789abcdefghjkmnpqrstvwxyz]{17}$' THEN 'binding:'||identifier
            END AS point
            FROM jsonb_object_keys(snapshot->'account_delta_keys') k(identifier)
        ), keys AS (
            SELECT hashtext(point) AS lock_key,bool_or(starts_with(point,'user:')) AS identity_first
            FROM points WHERE point IS NOT NULL GROUP BY 1
        )
        SELECT coalesce(array_agg(lock_key ORDER BY identity_first DESC,lock_key),ARRAY[]::integer[])
        INTO point_keys FROM keys;
        logical_rows:=2+cardinality(p_accounts)+cardinality(point_keys);
        logical_reads:=8;
        remaining_rows:=p_rows-logical_rows;
        remaining_reads:=p_reads-logical_reads;
        IF remaining_rows<0 OR remaining_reads<0 THEN
            RAISE EXCEPTION 'local binding epoch budget exceeded' USING ERRCODE='54000';
        END IF;
        FOREACH point_key IN ARRAY point_keys LOOP
            IF NOT pg_try_advisory_xact_lock_shared(1262569342,point_key) THEN
                RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
            END IF;
        END LOOP;

        -- The standard mirror policy preflight stays before binding epochs.
        IF snapshot->'mirror' IS DISTINCT FROM 'null'::jsonb THEN
            snapshot:=jsonb_set(snapshot,'{mirror}',(snapshot->'mirror')||jsonb_build_object(
                'budget_rows',remaining_rows,'budget_reads',remaining_reads));
            UPDATE ONLY pg_temp.kaname_binding_sequence_snapshot SET mirror=snapshot->'mirror' WHERE singleton;
            PERFORM kaname._authority_binding_mirror_policy_prepare_v3(snapshot);
        END IF;

        -- Keep the trigger footprint fixed until the account write commits.
        LOCK TABLE ONLY kaname.authority_binding_epoch, ONLY kaname_reconcile.binding_ordinary_root_epoch IN ROW EXCLUSIVE MODE;
        IF NOT EXISTS(
            SELECT FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
            WHERE t.tgrelid='kaname.authority_binding_epoch'::regclass
              AND t.tgname='binding_ordinary_root_update' AND t.tgtype=19 AND t.tgenabled='A'
              AND NOT (t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred) AND t.tgconstraint=0
              AND t.tgfoid='kaname._authority_binding_root_update_v1()'::regprocedure
              AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
              AND t.tgqual IS NULL
              AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v'
              AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
              AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='af75ef3f10a02552684ed8265d567dcabb6d7da074429c7907644900a948dc92'
        ) OR NOT EXISTS(
            SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE c.oid='kaname_reconcile.binding_ordinary_root_epoch'::regclass
              AND c.relowner=current_user::regrole AND n.nspowner=c.relowner
              AND c.relkind='r' AND c.relpersistence='p'
              AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition)
              AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
              AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
              AND NOT EXISTS(SELECT FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) g
                             WHERE a.attrelid=c.oid AND g.grantee<>c.relowner)
        ) THEN
            RAISE EXCEPTION 'local binding epoch root guard differs' USING ERRCODE='42501';
        END IF;
        PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR KEY SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001'; END IF;
        SELECT e.revision INTO normal_revision FROM ONLY kaname_reconcile.binding_ordinary_root_epoch e
        WHERE e.singleton FOR SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001'; END IF;
        PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e
        WHERE e.scope=ANY(p_accounts) ORDER BY e.scope FOR SHARE;
        IF (SELECT count(*) FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=ANY(p_accounts))<>cardinality(p_accounts) THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        actual:=kaname.authority_binding_epoch_read(p_accounts);
        IF actual IS DISTINCT FROM p_expected THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
        ALTER TABLE pg_temp.kaname_binding_sequence_snapshot
            ADD COLUMN local_guard_xid xid8, ADD COLUMN local_guard_revision bigint;
        UPDATE ONLY pg_temp.kaname_binding_sequence_snapshot
        SET local_guard_xid=pg_current_xact_id(),local_guard_revision=normal_revision WHERE singleton;
    ELSE
        logical_rows:=1+cardinality(p_accounts);
        logical_reads:=3;
        IF p_rows<logical_rows OR p_reads<logical_reads THEN
            RAISE EXCEPTION 'local binding epoch budget exceeded' USING ERRCODE='54000';
        END IF;
        IF kaname._authority_binding_local_epochs_match_v1(snapshot,p_accounts,p_expected) IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;
    END IF;

    decision_at:=clock_timestamp();
    UPDATE ONLY pg_temp.kaname_authority_attestation SET decision_at=authority_binding_local_epoch_lock_v1.decision_at;
    PERFORM kaname._authority_binding_mirror_epoch_v3(p_accounts,p_expected,decision_at);
    RETURN NEXT;
END;
$lock$;

-- Keep the deployed v3 entry intact for adjacent versions. The new entry
-- changes only the epoch comparison of the attested owner reservation.
DO $prepare$
DECLARE
    source record;
    body text;
    marker constant text:=$old$ IF kaname.authority_binding_epoch_read(p_accounts) IS DISTINCT FROM p_epochs THEN$old$;
BEGIN
    SELECT p.prosrc,pg_get_function_arguments(p.oid) AS args,pg_get_function_result(p.oid) AS result
    INTO STRICT source FROM pg_proc p
    WHERE p.oid='kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)'::regprocedure
      AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(source.prosrc,'UTF8')),'hex') IS DISTINCT FROM
       '1794be72bd1465da0730c854459d9550544605665ac5ef49a1919c5c7f9fbbfe'
       OR length(source.prosrc)-length(replace(source.prosrc,marker,''))<>length(marker) THEN
        RAISE EXCEPTION 'local binding stage reservation requires its original owner compiler' USING ERRCODE='55000';
    END IF;
    body:=replace(source.prosrc,marker,$new$ IF NOT has_function_privilege((proof->>'invoker_oid')::oid,
       'kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)','EXECUTE') THEN
  RAISE EXCEPTION 'local binding stage requires original reservation privilege' USING ERRCODE='42501';END IF;
 IF kaname._authority_binding_local_epochs_match_v1(snapshot,p_accounts,p_epochs) IS DISTINCT FROM true THEN$new$);
    -- The comparison also reads the ordinary root revision.
    body:=replace(body,'p_reads<2','p_reads<3');
    body:=replace(body,'p_reads-2','p_reads-3');
    body:=replace(body,'used+2+custody_reads','used+3+custody_reads');
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_local_sequence_prepare_v1(%s) RETURNS %s '
        'LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',source.args,source.result,body);
END;
$prepare$;

DO $acl$
DECLARE
    item record;
BEGIN
    FOR item IN SELECT a.grantee,r.rolname
        FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname_reconcile.binding_ordinary_root_epoch'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname_reconcile.binding_ordinary_root_epoch FROM %s CASCADE',
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    FOR item IN SELECT p.oid::regprocedure AS signature,a.grantee,r.rolname
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid IN ('kaname._authority_binding_root_update_v1()'::regprocedure,
                       'kaname._authority_binding_local_epochs_match_v1(jsonb,text[],jsonb)'::regprocedure,
                       'kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)'::regprocedure,
                       'kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer)'::regprocedure)
          AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.signature,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
END;
$acl$;

GRANT EXECUTE ON FUNCTION kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer),
    kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.authority_binding_local_sequence_prepare_v1(text,text[],jsonb,integer,integer);
DROP FUNCTION kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer);
DROP FUNCTION kaname._authority_binding_local_epochs_match_v1(jsonb,text[],jsonb);
DROP TRIGGER binding_ordinary_root_update ON kaname.authority_binding_epoch;
DROP FUNCTION kaname._authority_binding_root_update_v1();
DROP TABLE kaname_reconcile.binding_ordinary_root_epoch;
