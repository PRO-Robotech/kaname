-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

-- Only the recovery writer has an absolute deadline. Some legacy retries
-- carry both fields. An invalid explicit value is never a zero-minute TTL.
-- The invoker needs the same SELECT privilege as the delivery worker.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.bearer_letter_deadline_v1(kind text, body jsonb, recipient text, queued timestamptz)
RETURNS timestamptz LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $deadline$
DECLARE
    value text;
    exact_deadline timestamptz;
    fingerprint text;
BEGIN
    IF kind='mail.recovery.send' THEN
        IF body ? 'code_expires_at' THEN
            value := body->>'code_expires_at';
            IF value ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'
               AND pg_input_is_valid(value,'timestamp with time zone') THEN
                RETURN value::timestamptz;
            END IF;
            RETURN NULL;
        END IF;
    ELSIF kind NOT IN ('mail.verification.send','mail.email-change.send') THEN
        RETURN NULL;
    END IF;

    -- Relative minutes were rounded down. All three writers use the same
    -- code format and insert the code and letter in one transaction.
    fingerprint := encode(sha256(convert_to(
        translate(upper((body->>'code') COLLATE "C"),E'ILO -\t','110'),'UTF8')),'hex');
    CASE kind
        WHEN 'mail.recovery.send' THEN
            SELECT c.expires_at INTO exact_deadline FROM kaname.recovery_codes c
            WHERE c.user_id=recipient AND c.created_at=queued AND c.code_digest=fingerprint;
        WHEN 'mail.verification.send' THEN
            SELECT c.expires_at INTO exact_deadline FROM kaname.email_verification_codes c
            WHERE c.user_id=recipient AND c.created_at=queued AND c.code_digest=fingerprint;
        WHEN 'mail.email-change.send' THEN
            SELECT max(c.expires_at) INTO exact_deadline FROM kaname.email_change_codes c
            WHERE c.user_id=recipient AND c.created_at=queued AND c.code_digest=fingerprint;
    END CASE;
    IF exact_deadline IS NOT NULL THEN
        RETURN exact_deadline;
    END IF;
    value := body->>'code_valid_minutes';
    IF value ~ '^[0-9]{1,9}$' THEN
        RETURN queued + make_interval(mins => value::int);
    END IF;
    RETURN NULL;
EXCEPTION WHEN datetime_field_overflow OR interval_field_overflow THEN
    RETURN NULL;
END
$deadline$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.bearer_letter_deadline_v1(text,jsonb,text,timestamptz) TO PUBLIC;

-- An old sweeper runs on startup even if its pod has already lost readiness.
-- The source is locked before looking for a stamp, in the same order as
-- Claim / Finish. A VOLATILE trigger takes a fresh snapshot after waiting.
-- An owner archiving a terminal decision removes the stamp first.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.guard_bearer_letter_retention_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE deadline timestamptz;
BEGIN
    -- An old standalone migrator may have continued past the creation of
    -- the stamp table. There is no leased mail protocol on that schema.
    IF to_regclass('kaname.invite_mail_delivery') IS NULL THEN
        RETURN OLD;
    END IF;
    IF EXISTS (SELECT FROM kaname.invite_mail_delivery d WHERE d.mail_id=OLD.id) THEN
        RETURN NULL;
    END IF;
    IF OLD.event_type IN ('mail.recovery.send','mail.verification.send','mail.email-change.send')
       AND OLD.payload ? 'code'
       AND COALESCE(OLD.last_error,'') NOT IN ('invalid mail intent','recovery code no longer usable') THEN
        deadline := kaname.bearer_letter_deadline_v1(OLD.event_type,OLD.payload,OLD.resource_id,OLD.created_at);
        IF deadline > statement_timestamp() OR (deadline IS NULL AND OLD.sent_at IS NULL) THEN
            RETURN NULL;
        END IF;
    END IF;
    RETURN OLD;
END
$guard$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.guard_bearer_letter_retention_v1() FROM PUBLIC;
DROP TRIGGER IF EXISTS bearer_letter_retention_legacy ON kaname.invite_mail_outbox;
CREATE TRIGGER bearer_letter_retention BEFORE DELETE ON kaname.invite_mail_outbox
    FOR EACH ROW EXECUTE FUNCTION kaname.guard_bearer_letter_retention_v1();

-- +goose Down
SET LOCAL lock_timeout = '1s';
LOCK TABLE kaname.invite_mail_outbox, kaname.invite_mail_delivery IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $retention$
BEGIN
    IF EXISTS (
        SELECT FROM kaname.invite_mail_outbox m
        LEFT JOIN kaname.invite_mail_delivery d ON d.mail_id=m.id
        WHERE m.sent_at IS NULL AND (
            (m.event_type='mail.recovery.send' AND m.payload ? 'code_expires_at')
            OR (m.event_type IN ('mail.recovery.send','mail.verification.send','mail.email-change.send')
                AND d.mail_id IS NOT NULL))
    ) THEN
        RAISE EXCEPTION 'resolve outstanding bearer letters before rollback' USING ERRCODE='55000';
    END IF;
END
$retention$;
-- +goose StatementEnd
-- The previous product also writes absolute deadlines and runs its old
-- sweeper on restart. It needs this guard even for NEW letters after Down.
-- The migration owner removes the compatibility guard when retiring the
-- stamp table. Reapplication above replaces it under the same table lock.
ALTER TRIGGER bearer_letter_retention ON kaname.invite_mail_outbox
    RENAME TO bearer_letter_retention_legacy;
