-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- +kacho point-of-no-return: the lease protocol must fence legacy consumers on both outboxes
SET LOCAL lock_timeout = '10s';

-- The old consumers update their attempt counters before external I/O and
-- keep those transactions open until completion. Wait for neither queue
-- while holding the other: API transactions can write them in either order.
LOCK TABLE kaname.delivery_protocol, kaname.audit_outbox, kaname.audit_delivery,
    kaname.invite_mail_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
CREATE FUNCTION kaname.guard_delivery_fence_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE
    current_generation uuid;
    handoff_pending boolean;
BEGIN
    -- Acquire the protocol barrier before the statement locks source rows.
    -- An admitted legacy transaction retains it until its transport ACK or
    -- rollback. The pending-to-leased update has to wait for that boundary.
    SELECT p.generation, p.pending INTO STRICT current_generation, handoff_pending
    FROM kaname.delivery_protocol AS p WHERE p.singleton FOR SHARE;
    IF handoff_pending OR current_setting('kaname.leased_delivery_generation', true) = current_generation::text THEN
        RETURN NULL;
    END IF;
    -- The local setting identifies the worker protocol. The caller still
    -- needs every normal SQL privilege and the original claim/ACK checks.
    RAISE EXCEPTION 'legacy delivery is disabled by the current queue protocol' USING ERRCODE='55000';
END
$guard$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname.guard_delivery_fence_v1() FROM PUBLIC;
CREATE TRIGGER delivery_fence_audit_attempt BEFORE UPDATE OF attempts ON kaname.audit_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.guard_delivery_fence_v1();
CREATE TRIGGER delivery_fence_mail_attempt BEFORE UPDATE OF attempt_count ON kaname.invite_mail_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.guard_delivery_fence_v1();
-- A leased audit worker built before the fence inserts a claim before I/O.
-- Deny it at that boundary as well, since its unmarked ACK would fail later.
CREATE TRIGGER delivery_fence_audit_claim BEFORE INSERT ON kaname.audit_delivery
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.guard_delivery_fence_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname.mark_delivery_fence_generation_v1(p_generation uuid, p_queue text) RETURNS text
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $proof$
DECLARE
    required_triggers integer;
    enabled_triggers integer;
BEGIN
    -- Keep the proof through the caller's claim or ACK, including against
    -- ALTER TABLE DISABLE TRIGGER. These locks do not serialize workers.
    CASE p_queue
        WHEN 'audit' THEN
            LOCK TABLE kaname.audit_outbox, kaname.audit_delivery IN ROW EXCLUSIVE MODE;
            required_triggers := 2;
        WHEN 'mail' THEN
            LOCK TABLE kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE;
            required_triggers := 1;
        ELSE
            RAISE EXCEPTION 'unknown delivery queue' USING ERRCODE='22023';
    END CASE;

    -- pg_trigger uses event bits 2 for BEFORE, 4 for INSERT and 16 for UPDATE.
    SELECT count(*) INTO enabled_triggers
    FROM (VALUES
        ('audit','kaname.audit_outbox','delivery_fence_audit_attempt',18,'attempts'),
        ('audit','kaname.audit_delivery','delivery_fence_audit_claim',6,NULL),
        ('mail','kaname.invite_mail_outbox','delivery_fence_mail_attempt',18,'attempt_count')
    ) AS expected(queue, relation, trigger_name, trigger_type, update_column)
    JOIN pg_trigger AS t ON t.tgrelid=to_regclass(expected.relation) AND t.tgname=expected.trigger_name
    LEFT JOIN pg_attribute AS a ON a.attrelid=t.tgrelid AND a.attname=expected.update_column AND NOT a.attisdropped
    WHERE expected.queue=p_queue AND t.tgfoid=to_regprocedure('kaname.guard_delivery_fence_v1()')
      AND t.tgtype=expected.trigger_type AND t.tgenabled IN ('O','A') AND t.tgqual IS NULL AND t.tgnargs=0
      AND t.tgattr::text=CASE WHEN expected.update_column IS NULL THEN '' ELSE a.attnum::text END;
    IF enabled_triggers<>required_triggers OR current_setting('session_replication_role')='replica' THEN
        RAISE EXCEPTION 'delivery fence is unavailable for %', p_queue USING ERRCODE='55000';
    END IF;
    -- Callable by any regular worker. SECURITY INVOKER preserves all table
    -- ACL checks and the setting has no greater privilege than set_config.
    RETURN set_config('kaname.leased_delivery_generation', p_generation::text, true);
END
$proof$;
-- +goose StatementEnd
-- The invoker still needs the existing queue ACLs even if the installation
-- has revoked the default EXECUTE grant on newly created functions.
GRANT EXECUTE ON FUNCTION kaname.mark_delivery_fence_generation_v1(uuid,text) TO PUBLIC;

-- +goose Down
SET LOCAL lock_timeout = '10s';
-- This downgrade commits before the earlier delivery migrations can run.
-- Pause leased consumers and verify both queues before removing the fence.
LOCK TABLE kaname.delivery_protocol, kaname.audit_outbox, kaname.audit_delivery,
    kaname.invite_mail_outbox, kaname.invite_mail_delivery IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS (SELECT FROM kaname.audit_delivery) THEN
        RAISE EXCEPTION 'resolve outstanding audit attempts before rollback' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT FROM kaname.invite_mail_delivery) THEN
        RAISE EXCEPTION 'resolve pending mail delivery stamps before rollback' USING ERRCODE='55000';
    END IF;
    UPDATE kaname.delivery_protocol SET generation=gen_random_uuid(), leased=false, pending=false
    WHERE singleton AND (leased OR pending);
END
$pending$;
-- +goose StatementEnd

DROP FUNCTION kaname.mark_delivery_fence_generation_v1(uuid,text);
DROP TRIGGER delivery_fence_audit_claim ON kaname.audit_delivery;
DROP TRIGGER delivery_fence_mail_attempt ON kaname.invite_mail_outbox;
DROP TRIGGER delivery_fence_audit_attempt ON kaname.audit_outbox;
DROP FUNCTION kaname.guard_delivery_fence_v1();
