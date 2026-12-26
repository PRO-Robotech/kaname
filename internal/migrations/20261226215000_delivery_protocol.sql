-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

-- Both workers hold a shared row lock just while claiming. A deployment
-- with legacy consumers must first retire all of them. The activation UUID
-- is specific to this transition and does not authorize a maintenance resume.
CREATE TABLE kaname.delivery_protocol (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    generation uuid NOT NULL DEFAULT gen_random_uuid() CHECK (generation <> '00000000-0000-0000-0000-000000000000'),
    leased boolean NOT NULL,
    pending boolean NOT NULL,
    CHECK (NOT (leased AND pending))
);

WITH installation AS (
    SELECT EXISTS (SELECT FROM kaname.authority_role_actor_login)
        -- Three schema migrations emit pending retirement records even on
        -- an empty database. Treat any other record or delivery attempt as
        -- evidence of prior use, including on installations before Gen1.
        OR EXISTS (SELECT FROM kaname.audit_outbox a WHERE NOT coalesce((
            a.status='pending' AND a.attempts=0 AND a.sent_at IS NULL
            AND a.tenant_account_id='acc1a18042d81fb438d6' AND a.event_payload->>'actor'=''
            AND ((a.event_type='iam.access_binding.revoked' AND
                (a.event_payload->>'reason' LIKE 'module identity leaves the applied schema:%'
                 OR a.event_payload->>'reason' LIKE 'limit authority left the service:%'))
              OR (a.event_type='iam.group.deleted' AND a.event_payload->>'resource_id'='grp1ed8897b56bb9106f'
                  AND a.event_payload->>'reason' LIKE 'the quota reader right this group was created for is revoked%'))
        ),false))
        OR EXISTS (SELECT FROM kaname.invite_mail_outbox)
        -- The initial schema already includes the system account.
        OR EXISTS (SELECT FROM kaname.accounts WHERE id <> 'acc1a18042d81fb438d6') AS existing
)
INSERT INTO kaname.delivery_protocol(leased,pending) SELECT NOT existing,existing FROM installation;

-- Runtime enrollment of previous releases can grant DML on every service
-- table, even after this migration. Only the relation owner can switch the
-- protocol. Do not encode the owner's OID across logical restore.
-- +goose StatementBegin
CREATE FUNCTION kaname.guard_delivery_protocol() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=TG_RELID AND relowner=current_user::regrole) THEN
        RAISE EXCEPTION 'delivery activation requires the migration owner' USING ERRCODE='42501';
    END IF;
    RETURN NULL;
END
$guard$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.guard_delivery_protocol() FROM PUBLIC;
CREATE TRIGGER delivery_protocol_owner
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON kaname.delivery_protocol
    FOR EACH STATEMENT EXECUTE FUNCTION kaname.guard_delivery_protocol();

-- +goose StatementBegin
DO $privileges$
DECLARE actor name; item record;
BEGIN
    SELECT r.rolname INTO actor FROM pg_catalog.pg_roles r
    JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
    WHERE a.singleton;
    FOR item IN SELECT DISTINCT acl.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
        WHERE c.oid='kaname.delivery_protocol'::regclass AND acl.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname.delivery_protocol FROM %s CASCADE',
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    IF actor IS NOT NULL THEN
        -- PostgreSQL requires UPDATE on one column for SELECT ... FOR SHARE.
        EXECUTE format('GRANT SELECT,UPDATE(singleton) ON TABLE kaname.delivery_protocol TO %I',actor);
    END IF;
END
$privileges$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
-- Delivery-specific downgrades run first and must have drained their claims.
LOCK TABLE kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $dependents$
BEGIN
    IF to_regclass('kaname.audit_delivery') IS NOT NULL
       OR to_regclass('kaname.invite_mail_delivery') IS NOT NULL THEN
        RAISE EXCEPTION 'roll back audit and mail ownership first' USING ERRCODE='55000';
    END IF;
END
$dependents$;
-- +goose StatementEnd
DROP TABLE kaname.delivery_protocol;
DROP FUNCTION kaname.guard_delivery_protocol();
