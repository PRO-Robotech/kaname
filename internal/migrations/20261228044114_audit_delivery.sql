-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- +kacho point-of-no-return: the leased workers require both delivery tables and their shared protocol
SET LOCAL lock_timeout = '10s';

-- Only outstanding attempts live here. The immutable event, its transport
-- counters and the durable receipt remain in audit_outbox. The delivery
-- worker always locks protocol, source row, then attempt in that order.
CREATE TABLE kaname.audit_delivery (
    event_id text PRIMARY KEY,
    generation uuid NOT NULL,
    lease_token uuid NOT NULL,
    lease_until timestamptz NOT NULL
);

-- +goose StatementBegin
DO $audit$
DECLARE actor name; item record;
BEGIN
    SELECT r.rolname INTO actor FROM pg_catalog.pg_roles r
    JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
    WHERE a.singleton;

    FOR item IN
        SELECT DISTINCT acl.grantee, r.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
        WHERE c.oid='kaname.audit_delivery'::regclass AND acl.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname.audit_delivery FROM %s CASCADE',
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    IF actor IS NOT NULL THEN
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.audit_delivery TO %I', actor);
    END IF;
END
$audit$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
-- Goose commits each downgrade separately. Refuse the first drop if either
-- worker still has an obligation. Stop new claims before releasing the locks,
-- even if a subsequent downgrade never starts. The registration and address
-- change APIs can enqueue these two effects in opposite orders. Never wait
-- for the other queue while holding one of their table locks.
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
    -- Downgrade is an explicit maintenance pause. Neither a stale approval
    -- nor a controller reacting to an intermediate schema may resume it.
    UPDATE kaname.delivery_protocol SET generation=gen_random_uuid(), leased=false, pending=false
        WHERE singleton AND (leased OR pending);
END
$pending$;
-- +goose StatementEnd
DROP TABLE kaname.audit_delivery;
