-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Initial state for the isolated own keys load fixture, before Gen1 activation.
BEGIN;
LOCK TABLE kaname.authority_writer_protocol, kaname.authority_semantic_identity IN SHARE MODE;

CREATE TEMP TABLE binding_invite_slots ON COMMIT DROP AS
SELECT invite.key::int AS slot, invite.value AS user_id, owner.account_id, owner.user_id AS invited_by,
       format('binding-reg-%s-%s@kaname.example.test', :'binding_run', invite.key) AS email
FROM jsonb_each_text(:'binding_invitations'::jsonb) AS invite
JOIN jsonb_to_recordset(:'fixture'::jsonb->'people') AS owner(prefix text, user_id text, account_id text)
  ON owner.prefix = 'bindingInviter' || ((invite.key::int - invite.key::int / 15 - 1) % 6)::text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM kaname.authority_semantic_identity WHERE singleton AND phase = 'uninitialized') THEN
        RAISE EXCEPTION 'binding load invitations require initial authority preparation';
    END IF;
    IF (SELECT count(*) = 420 AND count(DISTINCT slot) = 420 AND count(DISTINCT user_id) = 420
           AND bool_and(slot BETWEEN 0 AND 449 AND slot % 15 <> 0 AND user_id ~ '^usr[0-9a-z]{17}$')
        FROM binding_invite_slots) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding load invitation plan must cover exactly the scheduled invited slots';
    END IF;
END $$;

-- Same initial row and default seven-day deadline as InsertPending. The user
-- insert triggers create the PENDING memberships under the dedicated inviters.
INSERT INTO kaname.users (id, account_id, external_id, email, invite_status, invited_by, created_at, invite_expires_at)
SELECT user_id, account_id, '', email, 'PENDING', invited_by, now(), now() + interval '168 hours'
FROM binding_invite_slots;

DO $$
BEGIN
    IF EXISTS (
        SELECT FROM binding_invite_slots AS invite WHERE NOT EXISTS (
            SELECT FROM kaname.memberships AS membership
            WHERE membership.user_id = invite.user_id AND membership.account_id = invite.account_id
              AND membership.state = 'PENDING' AND membership.invited_by = invite.invited_by
        )
    ) THEN
        RAISE EXCEPTION 'binding load invitation did not produce a pending membership';
    END IF;
END $$;

-- Mirror the normal account parent pointer through the outbox. Pending users
-- have no authenticated subject and no grants from this fixture.
INSERT INTO kaname.fga_outbox (event_type, payload)
SELECT 'fga.tuple.write', jsonb_build_object('user', 'account:' || account_id, 'relation', 'account',
                                           'object', 'iam_user:' || user_id)
FROM binding_invite_slots;
COMMIT;
