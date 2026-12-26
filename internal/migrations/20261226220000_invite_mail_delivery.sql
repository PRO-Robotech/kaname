-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

-- The source row is still the intent and sent_at still records SMTP acceptance.
-- Keep attempt ownership and a message's first stamp separate from its payload.
CREATE TABLE kaname.invite_mail_delivery (
    mail_id bigint PRIMARY KEY,
    message_key uuid NOT NULL DEFAULT gen_random_uuid(),
    message_domain text NOT NULL DEFAULT '',
    message_date timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_token uuid,
    lease_until timestamptz,
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    terminal boolean NOT NULL DEFAULT false,
    CONSTRAINT invite_mail_delivery_lease_check CHECK ((lease_token IS NULL) = (lease_until IS NULL))
);

-- +goose StatementBegin
DO $mail$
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
        WHERE c.oid='kaname.invite_mail_delivery'::regclass AND acl.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname.invite_mail_delivery FROM %s CASCADE',
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    IF actor IS NOT NULL THEN
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.invite_mail_delivery TO %I', actor);
    END IF;
END
$mail$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
-- Fail before waiting on a producer that may already hold another queue lock.
LOCK TABLE kaname.delivery_protocol, kaname.invite_mail_outbox, kaname.invite_mail_delivery IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS (SELECT FROM kaname.invite_mail_delivery) THEN
        RAISE EXCEPTION 'resolve pending mail delivery stamps before rollback' USING ERRCODE='55000';
    END IF;
END
$pending$;
-- +goose StatementEnd
DROP TABLE kaname.invite_mail_delivery;
