-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Test-only objects in the isolated own installation. No product ACL changes.
BEGIN;
SET LOCAL lock_timeout = '2s';
CREATE SCHEMA @fixture@;
REVOKE ALL ON SCHEMA @fixture@ FROM PUBLIC;

CREATE FUNCTION @fixture@.effects(normalized_email text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog AS $effects$
    WITH person AS (
        SELECT u.id, u.account_id, u.email, u.external_id, u.invite_status, u.email_verified_at
        FROM kaname.users u
        WHERE lower(u.email) = normalized_email
    ), account AS (
        SELECT a.id, a.name, a.owner_user_id
        FROM kaname.accounts a JOIN person u ON a.owner_user_id = u.id
    ), project AS (
        SELECT p.id, p.account_id, p.name
        FROM kaname.projects p JOIN account a ON p.account_id = a.id
    ), owner_binding AS (
        SELECT b.id
        FROM kaname.access_bindings b JOIN person u ON b.subject_id = u.id
        WHERE b.subject_type = 'user' AND b.resource_type = 'account' AND b.resource_id = u.account_id
            AND b.role_id = 'rol72122ce96bfec66e2' AND b.status = 'ACTIVE' AND b.deletion_protection
            AND b.target = '{"allInScope":true}'::jsonb
    ), project_binding AS (
        SELECT b.id
        FROM kaname.access_bindings b JOIN project p ON b.resource_id = p.id JOIN person u ON b.subject_id = u.id
        WHERE b.subject_type = 'user' AND b.resource_type = 'project' AND b.role_id = 'rol21232f297a57a5a74'
            AND b.status = 'ACTIVE' AND b.target = '{"allInScope":true}'::jsonb
    ), session AS (
        SELECT s.id, s.user_id, s.assurance_level, s.presented_methods, s.ended_at
        FROM kaname.human_sessions s JOIN person u ON s.user_id = u.id
    )
    SELECT jsonb_build_object(
        'user', (SELECT min(id) FROM person),
        'account', (SELECT min(id) FROM account),
        'project', (SELECT min(id) FROM project),
        'session', (SELECT min(id) FROM session),
        'effects', jsonb_build_object(
            'identity', (SELECT count(*) = 1 AND bool_and(email = normalized_email AND external_id LIKE 'own:%'
                         AND invite_status = 'ACTIVE' AND email_verified_at IS NULL) FROM person),
            'account', (SELECT count(*) = 1 AND bool_and(a.id = u.account_id AND a.name LIKE 'personal-cloud-%')
                        FROM account a JOIN person u ON a.owner_user_id = u.id),
            'project', (SELECT count(*) = 1 AND bool_and(name = 'default') FROM project),
            'owner_binding', (SELECT count(*) = 1 FROM owner_binding b
                              JOIN kaname.access_binding_subjects s ON s.binding_id = b.id
                              JOIN person u ON s.subject_id = u.id WHERE s.subject_type = 'user'),
            'project_binding', (SELECT count(*) = 1 FROM project_binding b
                                JOIN kaname.access_binding_subjects s ON s.binding_id = b.id
                                JOIN person u ON s.subject_id = u.id WHERE s.subject_type = 'user'),
            'effective_owner', (SELECT count(*) = 1 FROM kaname.relation_fact f
                                JOIN person u ON f.object_id = u.account_id AND f.subject = 'user:' || u.id
                                WHERE f.object_type = 'account' AND f.relation = 'owner'),
            'effective_project_admin', (SELECT count(*) = 1 FROM kaname.relation_fact f JOIN project p ON f.object_id = p.id
                                        JOIN person u ON f.subject = 'user:' || u.id
                                        WHERE f.object_type = 'project' AND f.relation = 'admin'),
            'reconcile', (SELECT count(*) = 1 FROM kaname.binding_reconcile_work w
                          JOIN owner_binding b ON w.binding_id = b.id WHERE w.requested >= 1),
            'password', (SELECT count(*) = 1 AND bool_and(m.kind = 'password')
                         FROM kaname.user_login_methods m JOIN person u ON m.user_id = u.id),
            'session', (SELECT count(*) = 1 AND bool_and(assurance_level = '1' AND ended_at IS NULL
                        AND presented_methods = ARRAY['password']::text[]) FROM session),
            'audit', (SELECT count(*) = 1 AND bool_and(a.tenant_account_id = u.account_id
                      AND a.event_payload->>'lane' = 'password' AND a.event_payload->'invited' = 'false'::jsonb
                      AND a.event_payload->>'session_id' = (SELECT min(id) FROM session))
                      FROM kaname.audit_outbox a JOIN person u ON a.event_payload->>'user_id' = u.id
                      WHERE a.event_type = 'iam.user.registered'),
            'verification', (SELECT count(*) = 1 AND bool_and(c.user_id = (SELECT min(id) FROM person)
                              AND c.consumed_at IS NULL) FROM kaname.email_verification_codes c
                              WHERE lower(c.email) = normalized_email),
            'mail', (SELECT count(*) = 1 AND bool_and(m.payload->>'user_id' = (SELECT min(id) FROM person))
                     FROM kaname.invite_mail_outbox m
                     WHERE m.event_type = 'mail.verification.send' AND lower(m.payload->>'to') = normalized_email)
        )
    );
$effects$;
REVOKE ALL ON FUNCTION @fixture@.effects(text) FROM PUBLIC;

CREATE FUNCTION @fixture@.pause() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $pause$
DECLARE
    slot integer;
    normalized_email text;
    observed jsonb;
    missing text;
BEGIN
    -- The identity ledger is populated immediately by the users INSERT.
    -- Queue this callback before the application schedules policy carrier
    -- updates. Keep the role revisions free until both COMMIT slots open,
    -- so the test's pause does not prolong either transaction's carrier locks.
    SELECT lower(u.email) INTO normalized_email FROM kaname.users u
      WHERE u.id=NEW.id AND lower(u.email) IN ('@email_a@', '@email_b@');
    IF NOT FOUND THEN RETURN NULL; END IF;
    CASE normalized_email
        WHEN '@email_a@' THEN slot := 1;
        WHEN '@email_b@' THEN slot := 2;
        ELSE RAISE EXCEPTION 'unexpected Kind registration barrier coordinate';
    END CASE;
    observed := @fixture@.effects(normalized_email);
    SELECT string_agg(e.key, ', ' ORDER BY e.key) INTO missing
    FROM jsonb_each(observed->'effects') AS e WHERE e.value IS DISTINCT FROM 'true'::jsonb;
    IF observed->>'user' IS DISTINCT FROM NEW.id OR missing IS NOT NULL THEN
        RAISE EXCEPTION 'registration effects incomplete before Kind commit barrier: %', coalesce(missing, 'identity');
    END IF;
    PERFORM pg_advisory_xact_lock(@lock_namespace@, slot);
    RETURN NULL;
END;
$pause$;
REVOKE ALL ON FUNCTION @fixture@.pause() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER @fixture@
    AFTER INSERT ON kaname.issued_user_ids DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION @fixture@.pause();
COMMIT;
