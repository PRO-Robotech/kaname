-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- The application receipt is the last row lock of a binding transaction.
-- Do not lock the work row during the signed calculation, or a long apply
-- would prevent both renewals and takeover. The deferred operation runs in
-- the same transaction, after the receipt, with that row still locked.
CREATE FUNCTION kaname._authority_binding_follow_on_commit_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $commit$
BEGIN
    IF TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_binding_sequence_snapshot')
       OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP<>'UPDATE'
       OR OLD.follow_generation IS NOT NULL OR NEW.follow_generation IS NULL OR NEW.follow_token IS NULL
       OR NOT EXISTS (SELECT FROM pg_temp.kaname_binding_sequence_snapshot s
                      WHERE s.singleton AND s.consumed AND s.binding_id=NEW.binding_id
                      AND s.follow_token=NEW.follow_token AND s.follow_generation=NEW.follow_generation
                      AND s.follow_xid=pg_current_xact_id()) THEN
        RAISE EXCEPTION 'binding continuation requires completed owner validation' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY kaname.binding_reconcile_work
        SET requested=greatest(requested,NEW.follow_generation+1)
        WHERE binding_id=NEW.binding_id AND lease_token=NEW.follow_token
          AND lease_generation=NEW.follow_generation AND completed<NEW.follow_generation
          AND requested>=NEW.follow_generation AND applied_generation=NEW.follow_generation
          AND lease_until>clock_timestamp();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding continuation lost its lease or receipt' USING ERRCODE='40001';
    END IF;
    RETURN NULL;
END
$commit$;

-- Internal to the owner-validated change classifier. This is deliberately
-- not an API that accepts deltas or a list of keys from a runtime client.
CREATE FUNCTION kaname.authority_binding_require_follow_on_v1(p_binding text,p_generation bigint,p_token uuid)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $follow$
DECLARE
    snapshot jsonb;
    proof jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR current_setting('transaction_isolation')<>'read committed'
       OR p_binding IS NULL OR p_binding='' OR p_generation IS NULL OR p_generation<1 OR p_token IS NULL THEN
        RAISE EXCEPTION 'binding continuation requires a signed global participant' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    IF snapshot->>'binding_id' IS DISTINCT FROM p_binding OR snapshot->>'consumed' IS DISTINCT FROM 'false'
       OR snapshot->'accounts' IS DISTINCT FROM 'null'::jsonb OR snapshot->'mirror' IS DISTINCT FROM 'null'::jsonb
       OR snapshot ? 'follow_generation' THEN
        RAISE EXCEPTION 'binding continuation requires the same unconsumed owner snapshot' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.binding_reconcile_work
                  WHERE binding_id=p_binding AND lease_token=p_token AND lease_generation=p_generation
                    AND lease_until>clock_timestamp() AND completed<p_generation AND requested>=p_generation
                    AND applied_generation IS DISTINCT FROM p_generation) THEN
        RAISE EXCEPTION 'binding continuation lost its lease' USING ERRCODE='40001';
    END IF;
    ALTER TABLE pg_temp.kaname_binding_sequence_snapshot
        ADD COLUMN follow_generation bigint, ADD COLUMN follow_token uuid, ADD COLUMN follow_xid xid8;
    CREATE CONSTRAINT TRIGGER binding_follow_on_commit
        AFTER UPDATE ON pg_temp.kaname_binding_sequence_snapshot
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (OLD.follow_generation IS NULL AND NEW.follow_generation IS NOT NULL)
        EXECUTE FUNCTION kaname._authority_binding_follow_on_commit_v1();
    UPDATE pg_temp.kaname_binding_sequence_snapshot
        SET follow_generation=p_generation,follow_token=p_token,follow_xid=pg_current_xact_id()
        WHERE singleton AND binding_id=p_binding;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding continuation was not prepared' USING ERRCODE='42501';
    END IF;
END
$follow$;
REVOKE ALL ON FUNCTION kaname._authority_binding_follow_on_commit_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION kaname.authority_binding_require_follow_on_v1(text,bigint,uuid) FROM PUBLIC;
-- Fresh installations can have explicit function privileges from the
-- migrator's default ACL. Only the schema owner may arrange a continuation.
DO $acl$
DECLARE grant_row record;
BEGIN
    FOR grant_row IN SELECT p.oid::regprocedure AS signature,r.rolname
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) acl
        JOIN pg_roles r ON r.oid=acl.grantee
        WHERE p.oid IN ('kaname._authority_binding_follow_on_commit_v1()'::regprocedure,
                         'kaname.authority_binding_require_follow_on_v1(text,bigint,uuid)'::regprocedure)
          AND acl.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I CASCADE',grant_row.signature,grant_row.rolname);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.authority_binding_require_follow_on_v1(text,bigint,uuid);
DROP FUNCTION kaname._authority_binding_follow_on_commit_v1();
