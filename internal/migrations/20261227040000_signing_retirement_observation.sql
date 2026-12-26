-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-signing-retirement.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

ALTER TABLE kaname.token_signing_keys
    ADD COLUMN retirement_seen_at timestamptz,
    ADD COLUMN retirement_xid xid8;

-- These two migrations ship in the same release. Also fence a stopped
-- installation returning from a partial Down. Rewriting the singleton
-- invalidates an approval for the prior head without changing lease UUIDs.
UPDATE ONLY kaname.delivery_protocol
SET response_review_pending = true
WHERE singleton AND (response_review_pending OR NOT leased OR pending
    OR EXISTS (SELECT FROM kaname.authority_role_actor_login)
    OR EXISTS (SELECT FROM kaname.token_signing_keys)
    OR EXISTS (SELECT FROM kaname.operations)
    OR EXISTS (SELECT FROM kaname.accounts WHERE id <> 'acc1a18042d81fb438d6')
    OR EXISTS (SELECT FROM kaname.invite_mail_outbox)
    OR EXISTS (SELECT FROM kaname.audit_delivery)
    OR EXISTS (SELECT FROM kaname.invite_mail_delivery));

-- A concurrent issuer can still see the old ACTIVE throughout a delayed
-- COMMIT. Use the top-level transaction ID, even when the transition was in
-- a savepoint. A pre-upgrade RETIRED row is already committed but unseen.
-- +goose StatementBegin
CREATE FUNCTION kaname.guard_signing_retirement_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
    IF TG_OP='UPDATE' AND NEW.state='REMOVED' AND OLD.state NOT IN ('RETIRED','REMOVED') THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT' OR (NEW.state='RETIRED' AND OLD.state <> 'RETIRED') THEN
        NEW.retirement_seen_at := NULL;
        NEW.retirement_xid := CASE WHEN NEW.state='RETIRED' THEN pg_current_xact_id() END;
        RETURN NEW;
    END IF;

    NEW.retirement_xid := OLD.retirement_xid;
    -- Keep the recorded transition after removal or compromise, including
    -- rewraps. Only a new entry into RETIRED can start another window.
    IF OLD.state <> 'RETIRED' THEN
        NEW.retirement_seen_at := OLD.retirement_seen_at;
        RETURN NEW;
    END IF;
    IF NEW.state = 'RETIRED' AND OLD.retirement_seen_at IS NULL AND NEW.retirement_seen_at IS NOT NULL THEN
        IF OLD.retirement_xid IS NOT DISTINCT FROM pg_current_xact_id() THEN
            RETURN NULL;
        END IF;
        -- An old issuer may choose iat after its last read of ACTIVE. Do
        -- not start the window until those issuers have actually retired.
        PERFORM FROM ONLY kaname.delivery_protocol
            WHERE singleton AND NOT response_review_pending FOR SHARE SKIP LOCKED;
        IF NOT FOUND THEN RETURN NULL; END IF;
        NEW.retirement_seen_at := clock_timestamp();
        RETURN NEW;
    END IF;

    NEW.retirement_seen_at := OLD.retirement_seen_at;
    IF NEW.state='REMOVED' THEN
        -- corelib tokenpolicy.KeyRemovalGrace. The previous binary checks
        -- age on its local clock, then conditionally updates only by state.
        IF OLD.retirement_seen_at IS NULL
           OR greatest(OLD.created_at, OLD.activated_at, OLD.retired_at, OLD.retirement_seen_at)
              > clock_timestamp() - interval '105 minutes' THEN
            RETURN NULL;
        END IF;
        NEW.removed_at := clock_timestamp();
    END IF;
    RETURN NEW;
END
$guard$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.guard_signing_retirement_v1() FROM PUBLIC;
CREATE TRIGGER signing_retirement_observation
    BEFORE INSERT OR UPDATE ON kaname.token_signing_keys
    FOR EACH ROW EXECUTE FUNCTION kaname.guard_signing_retirement_v1();

-- +goose Down
LOCK TABLE kaname.token_signing_keys IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $outstanding$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.token_signing_keys
        WHERE state='RETIRED' AND (retirement_seen_at IS NULL
            OR greatest(created_at, activated_at, retired_at, retirement_seen_at)
               > clock_timestamp() - interval '105 minutes')) THEN
        RAISE EXCEPTION 'complete the observed signing key retirement window before rollback'
            USING ERRCODE='55000';
    END IF;
END
$outstanding$;
-- +goose StatementEnd
DROP TRIGGER signing_retirement_observation ON kaname.token_signing_keys;
DROP FUNCTION kaname.guard_signing_retirement_v1();
ALTER TABLE kaname.token_signing_keys
    DROP COLUMN retirement_seen_at,
    DROP COLUMN retirement_xid;
