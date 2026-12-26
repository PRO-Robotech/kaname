-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

BEGIN;
SET LOCAL lock_timeout = '2s';
CREATE SCHEMA @fixture@;
REVOKE ALL ON SCHEMA @fixture@ FROM PUBLIC;

-- Only the synthetic users under test are held. The single blind lane can be
-- observed in the isolated entry installation without seeing its input address.
CREATE TABLE @fixture@.target (
    label text PRIMARY KEY,
    person text UNIQUE,
    address text,
    mode text NOT NULL DEFAULT 'observe' CHECK (mode IN ('observe', 'hold', 'refuse')),
    CHECK ((person IS NULL) = (address IS NULL))
);
CREATE UNIQUE INDEX ON @fixture@.target ((person IS NULL)) WHERE person IS NULL;
INSERT INTO @fixture@.target (label) VALUES ('blind');

CREATE TABLE @fixture@.admitted (
    dispatch_id bigint PRIMARY KEY,
    label text NOT NULL REFERENCES @fixture@.target (label),
    had_person boolean NOT NULL,
    issued_at timestamptz NOT NULL,
    deadline timestamptz NOT NULL,
    consumer_deferred boolean NOT NULL
);

CREATE FUNCTION @fixture@.observe_admission() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    target @fixture@.target;
BEGIN
    SELECT * INTO target FROM @fixture@.target AS t WHERE t.person IS NOT DISTINCT FROM NEW.user_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;
    INSERT INTO @fixture@.admitted VALUES (
        NEW.id, target.label, NEW.user_id IS NOT NULL, NEW.requested_at, NEW.expires_at, target.mode = 'hold'
    );
    IF target.mode = 'hold' THEN
        -- Prevent any consumer from choosing this row until the probe releases
        -- it. If the probe is interrupted, defer at most until its real expiry.
        NEW.available_at := NEW.expires_at;
    ELSIF target.mode = 'refuse' THEN
        RAISE EXCEPTION 'synthetic recovery admission rolled back' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION @fixture@.observe_admission() FROM PUBLIC;
CREATE TRIGGER @fixture@ BEFORE INSERT ON kaname.recovery_dispatch
FOR EACH ROW EXECUTE FUNCTION @fixture@.observe_admission();

CREATE FUNCTION @fixture@.snapshot(case_label text) RETURNS jsonb
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $body$
    SELECT jsonb_build_object(
        'admitted', admissions.total,
        'bound', admissions.bound,
        'pending', admissions.pending,
        'held', admissions.held,
        'live', codes.live,
        'live_id', codes.live_id,
        'consumed', codes.consumed,
        'live_deadline', to_char(codes.deadline AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
        'admitted_deadline_matches', EXISTS (SELECT FROM @fixture@.admitted AS a
            WHERE a.label = t.label AND a.issued_at = codes.issued_at AND a.deadline = codes.deadline),
        'mail', mail.total,
        'mail_deadline_matches', mail.deadline_matches,
        'recipient_charged', coalesce((SELECT sent FROM kaname.invite_mail_windows AS w
                                      WHERE w.kind = 'recovery' AND w.recipient = t.address), 0)
    )
    FROM @fixture@.target AS t
    CROSS JOIN LATERAL (
        SELECT count(*) AS total, count(*) FILTER (WHERE a.had_person) AS bound,
               count(q.id) AS pending,
               count(q.id) FILTER (WHERE a.consumer_deferred AND q.available_at = a.deadline
                                   AND q.expires_at = a.deadline AND q.requested_at = a.issued_at
                                   AND q.expires_at > clock_timestamp()) AS held
        FROM @fixture@.admitted AS a
        LEFT JOIN kaname.recovery_dispatch AS q ON q.id = a.dispatch_id
        WHERE a.label = t.label
    ) AS admissions
    CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE c.consumed_at IS NULL AND c.expires_at > clock_timestamp()) AS live,
               max(c.id) FILTER (WHERE c.consumed_at IS NULL AND c.expires_at > clock_timestamp()) AS live_id,
               max(c.issued_at) FILTER (WHERE c.consumed_at IS NULL AND c.expires_at > clock_timestamp()) AS issued_at,
               max(c.expires_at) FILTER (WHERE c.consumed_at IS NULL AND c.expires_at > clock_timestamp()) AS deadline,
               count(*) FILTER (WHERE c.consumed_at IS NOT NULL) AS consumed
        FROM kaname.recovery_codes AS c WHERE c.user_id = t.person
    ) AS codes
    CROSS JOIN LATERAL (
        SELECT count(*) AS total, count(*) FILTER (
            WHERE (m.payload->>'code_expires_at')::timestamptz = codes.deadline
        ) AS deadline_matches
        FROM kaname.invite_mail_outbox AS m
        WHERE m.event_type = 'mail.recovery.send' AND m.resource_id = t.person
    ) AS mail
    WHERE t.label = case_label;
$body$;
COMMIT;
