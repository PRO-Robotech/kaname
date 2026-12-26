-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

SET LOCAL ROLE kaname_migrator;
CREATE SCHEMA kind_recovery_fixture;
CREATE TABLE kind_recovery_fixture.target (
    user_id text PRIMARY KEY,
    address text NOT NULL,
    unknown_address text NOT NULL,
    fresh_after timestamptz
);
INSERT INTO kind_recovery_fixture.target(user_id,address,unknown_address)
SELECT id,email,'aa-'||current_setting('kind_aa.run')||'-unknown@kaname.example.test'
FROM kaname.users WHERE email='aa-'||current_setting('kind_aa.run')||'-queue@kaname.example.test';

CREATE TABLE kind_recovery_fixture.item (
    recipient text PRIMARY KEY CHECK (recipient IN ('known','unknown')),
    id bigint NOT NULL UNIQUE,
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);

DO $fixture$
BEGIN
    IF (SELECT count(*) FROM kind_recovery_fixture.target) <> 1
      OR EXISTS (
        SELECT FROM kaname.users u JOIN kind_recovery_fixture.target t ON u.email=t.unknown_address
      ) THEN
        RAISE EXCEPTION 'S28 expected a registered fixture and an unused address';
    END IF;
END
$fixture$;

-- The two POSTs are the only recovery requests sent while this trigger is
-- installed on the isolated fixture. Only scheduling is held. The timestamp,
-- deadline, identity and witness still come from the real API transaction.
CREATE FUNCTION kind_recovery_fixture.capture() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $capture$
BEGIN
    IF NEW.user_id IS NULL OR EXISTS (
        SELECT FROM kind_recovery_fixture.target WHERE user_id=NEW.user_id
    ) THEN
        INSERT INTO kind_recovery_fixture.item VALUES (
            CASE WHEN NEW.user_id IS NULL THEN 'unknown' ELSE 'known' END,
            NEW.id,NEW.requested_at,NEW.expires_at);
        NEW.available_at := 'infinity'::timestamptz;
    END IF;
    RETURN NEW;
END
$capture$;
REVOKE ALL ON FUNCTION kind_recovery_fixture.capture() FROM PUBLIC;
CREATE TRIGGER kind_recovery_capture BEFORE INSERT ON kaname.recovery_dispatch
FOR EACH ROW EXECUTE FUNCTION kind_recovery_fixture.capture();

CREATE VIEW kind_recovery_fixture.effects AS
SELECT
    NOT EXISTS (SELECT FROM kaname.recovery_dispatch q JOIN kind_recovery_fixture.item i USING(id)) AS drained,
    NOT EXISTS (SELECT FROM kaname.recovery_dispatch q WHERE q.user_id=t.user_id) AS no_known_pending,
    (SELECT count(*) FROM kaname.recovery_codes c WHERE c.user_id=t.user_id) AS codes,
    (SELECT count(*) FROM kaname.recovery_codes c JOIN kind_recovery_fixture.item i ON i.recipient='known'
        WHERE c.user_id=t.user_id AND (c.issued_at,c.expires_at)=(i.requested_at,i.expires_at)
        AND c.consumed_at IS NULL) AS original_codes,
    (SELECT count(*) FROM kaname.recovery_codes c WHERE c.user_id=t.user_id AND c.issued_at>=t.fresh_after
        AND c.expires_at=c.issued_at+interval '5 minutes' AND c.consumed_at IS NULL) AS fresh_codes,
    (SELECT count(*) FROM kaname.invite_mail_outbox m WHERE m.event_type='mail.recovery.send'
        AND (m.resource_id=t.user_id OR m.payload->>'user_id'=t.user_id OR m.payload->>'to'=t.address)
    ) AS letters,
    (SELECT count(*) FROM kaname.invite_mail_outbox m WHERE m.event_type='mail.recovery.send'
        AND m.resource_kind='RecoveryMail' AND m.resource_id=t.user_id AND m.payload->>'user_id'=t.user_id
        AND m.payload->>'to'=t.address AND coalesce(m.payload->>'code','')<>'') AS addressed_letters,
    coalesce((SELECT sent FROM kaname.invite_mail_windows WHERE kind='recovery' AND recipient=t.address),0) AS charged,
    NOT EXISTS (SELECT FROM kaname.users u WHERE u.email=t.unknown_address)
      AND NOT EXISTS (SELECT FROM kaname.invite_mail_outbox m
        WHERE m.event_type='mail.recovery.send' AND m.payload->>'to'=t.unknown_address)
      AND NOT EXISTS (SELECT FROM kaname.invite_mail_windows w WHERE w.kind='recovery' AND w.recipient=t.unknown_address)
      AS no_unknown_effect
FROM kind_recovery_fixture.target t;
