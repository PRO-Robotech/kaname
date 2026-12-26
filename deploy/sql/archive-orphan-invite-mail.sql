-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Owner maintenance for kaname#1282. See archive-orphan-invite-mail.md.
\set ON_ERROR_STOP on
\set VERBOSITY verbose

BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL lock_timeout = '1s';
SET LOCAL synchronous_commit = on;

SELECT set_config('kaname_orphan_archive.mail_id', :'mail_id', true) AS mail_id,
       set_config('kaname_orphan_archive.message_key', :'message_key', true) AS message_key,
       set_config('kaname_orphan_archive.pause_generation', :'pause_generation', true) AS pause_generation,
       set_config('kaname_orphan_archive.relay_decision', :'relay_decision', true) AS relay_decision,
       set_config('kaname_orphan_archive.review_id', :'review_id', true) AS review_id
\gset archive_input_

-- Block producers as well as consumers. With the lock on the source table,
-- the absence of the row remains true through the archive commit.
LOCK TABLE kaname.delivery_protocol, kaname.invite_mail_outbox,
    kaname.invite_mail_delivery IN ACCESS EXCLUSIVE MODE NOWAIT;

DO $archive$
DECLARE
    owner_oid oid := current_user::regrole;
    target_id bigint := current_setting('kaname_orphan_archive.mail_id')::bigint;
    target_key uuid := current_setting('kaname_orphan_archive.message_key')::uuid;
    expected_generation uuid := current_setting('kaname_orphan_archive.pause_generation')::uuid;
    decision text := current_setting('kaname_orphan_archive.relay_decision');
    review uuid := current_setting('kaname_orphan_archive.review_id')::uuid;
    zero_uuid constant uuid := '00000000-0000-0000-0000-000000000000';
    archive_table oid;
    grant_role text;
    prior record;
BEGIN
    IF target_id <= 0 OR zero_uuid IN (target_key, expected_generation, review)
       OR decision NOT IN ('accepted', 'not_accepted', 'unknown_retire') THEN
        RAISE EXCEPTION 'invalid orphan mail archive parameters' USING ERRCODE='22023';
    END IF;
    IF (SELECT count(*) FROM pg_class WHERE relowner=owner_oid AND oid IN (
            'kaname.delivery_protocol'::regclass, 'kaname.invite_mail_outbox'::regclass,
            'kaname.invite_mail_delivery'::regclass)) <> 3 THEN
        RAISE EXCEPTION 'orphan mail archive requires the migration owner' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol WHERE singleton AND NOT leased
                   AND NOT pending AND generation=expected_generation) THEN
        RAISE EXCEPTION 'orphan mail archive requires the reviewed maintenance pause' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT FROM kaname.invite_mail_outbox WHERE id=target_id) THEN
        RAISE EXCEPTION 'reviewed mail still has a source row' USING ERRCODE='55000';
    END IF;

    IF to_regnamespace('kaname_delivery_archive') IS NULL THEN
        CREATE SCHEMA kaname_delivery_archive;
        FOR grant_role IN
            SELECT DISTINCT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END
            FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
            WHERE n.nspname='kaname_delivery_archive' AND a.grantee<>owner_oid
        LOOP
            EXECUTE format('REVOKE ALL ON SCHEMA kaname_delivery_archive FROM %s CASCADE', grant_role);
        END LOOP;
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_namespace n WHERE n.nspname='kaname_delivery_archive' AND n.nspowner=owner_oid
        AND NOT EXISTS (SELECT FROM aclexplode(n.nspacl) a WHERE a.grantee<>owner_oid)
    ) THEN
        RAISE EXCEPTION 'orphan mail archive schema must be private and migration-owned' USING ERRCODE='42501';
    END IF;

    IF to_regclass('kaname_delivery_archive.orphan_invite_mail') IS NULL THEN
        CREATE TABLE kaname_delivery_archive.orphan_invite_mail (
            mail_id bigint PRIMARY KEY,
            message_key uuid NOT NULL UNIQUE,
            message_domain text NOT NULL,
            message_date timestamptz NOT NULL,
            available_at timestamptz NOT NULL,
            lease_until timestamptz,
            terminal boolean NOT NULL,
            relay_decision text NOT NULL CHECK (relay_decision IN ('accepted', 'not_accepted', 'unknown_retire')),
            review_id uuid NOT NULL,
            pause_generation uuid NOT NULL,
            archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            archived_by name NOT NULL DEFAULT session_user
        );
        FOR grant_role IN
            SELECT DISTINCT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END
            FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
            WHERE c.oid='kaname_delivery_archive.orphan_invite_mail'::regclass AND a.grantee<>owner_oid
        LOOP
            EXECUTE format('REVOKE ALL ON TABLE kaname_delivery_archive.orphan_invite_mail FROM %s CASCADE', grant_role);
        END LOOP;
    END IF;
    archive_table := 'kaname_delivery_archive.orphan_invite_mail'::regclass;
    IF NOT EXISTS (
        SELECT FROM pg_class c WHERE c.oid=archive_table AND c.relowner=owner_oid
        AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition AND NOT c.relrowsecurity
        AND NOT EXISTS (SELECT FROM pg_inherits WHERE archive_table IN (inhrelid,inhparent))
    ) THEN
        RAISE EXCEPTION 'orphan mail archive must be a permanent migration-owned table' USING ERRCODE='42501';
    END IF;
    LOCK TABLE kaname_delivery_archive.orphan_invite_mail IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF EXISTS (
        SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.oid=archive_table AND a.grantee<>owner_oid
    ) OR EXISTS (
        SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
        WHERE c.attrelid=archive_table AND a.grantee<>owner_oid
    ) OR EXISTS (
        SELECT FROM pg_trigger WHERE tgrelid=archive_table AND NOT tgisinternal
    ) OR EXISTS (
        SELECT FROM pg_rewrite WHERE ev_class=archive_table
    ) THEN
        RAISE EXCEPTION 'orphan mail archive has unexpected grants or write hooks' USING ERRCODE='42501';
    END IF;

    SELECT message_key, relay_decision, review_id, pause_generation INTO prior
    FROM kaname_delivery_archive.orphan_invite_mail WHERE mail_id=target_id;
    IF FOUND THEN
        IF (prior.message_key, prior.relay_decision, prior.review_id, prior.pause_generation)
           IS DISTINCT FROM (target_key, decision, review, expected_generation)
           OR EXISTS (SELECT FROM kaname.invite_mail_delivery WHERE mail_id=target_id) THEN
            RAISE EXCEPTION 'orphan mail archive already contains a conflicting record' USING ERRCODE='55000';
        END IF;
        RETURN;
    END IF;

    INSERT INTO kaname_delivery_archive.orphan_invite_mail (
        mail_id, message_key, message_domain, message_date, available_at, lease_until, terminal,
        relay_decision, review_id, pause_generation
    )
    SELECT d.mail_id, d.message_key, d.message_domain, d.message_date, d.available_at, d.lease_until, d.terminal,
           decision, review, expected_generation
    FROM ONLY kaname.invite_mail_delivery d
    WHERE d.mail_id=target_id AND d.message_key=target_key
      AND (d.lease_until IS NULL OR d.lease_until<=clock_timestamp());
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reviewed orphan mail stamp is absent, different, or still leased' USING ERRCODE='55000';
    END IF;

    DELETE FROM ONLY kaname.invite_mail_delivery WHERE mail_id=target_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'orphan mail delivery stamp was not removed' USING ERRCODE='55000';
    END IF;
END
$archive$;

COMMIT;
