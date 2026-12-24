-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Только для одноразовой базы Kind до активации. Здесь кладётся «Дано» AWI-12 в форме
-- после C6. Продолжение после активации идёт штатными глаголами службы.
BEGIN;
LOCK TABLE kaname.authority_writer_protocol, kaname.authority_semantic_identity IN SHARE MODE;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM kaname.authority_semantic_identity WHERE singleton AND phase = 'uninitialized') THEN
        RAISE EXCEPTION 'passwordless stand fixtures require initial authority preparation';
    END IF;
END $$;

CREATE TEMP TABLE fixture_people ON COMMIT DROP AS
SELECT plan.*, 'acb' || substr(account_id, 4) AS owner_binding_id
FROM jsonb_to_recordset(:'fixture'::jsonb->'people') AS plan(
    user_id text, account_id text, email text, verified boolean,
    key_id text, credential_id text, handle text, public_key text);

-- Подготовка идёт до запуска процесса, который проецирует эти же величины.
-- Триггеры учитывают личные аккаунты и начальные ключи в обычном порядке.
INSERT INTO kaname.own_ceilings AS stated (kind, limit_value)
SELECT key, value::bigint FROM jsonb_each_text(:'fixture'::jsonb->'ceilings')
ON CONFLICT (kind) DO UPDATE SET limit_value = EXCLUDED.limit_value
WHERE stated.limit_value IS DISTINCT FROM EXCLUDED.limit_value;

INSERT INTO kaname.accounts (id, name, owner_user_id)
SELECT account_id, 'personal-cloud-' || substr(account_id, 4), user_id FROM fixture_people;

INSERT INTO kaname.users (id, account_id, external_id, email, invite_status, email_verified_at, recovery_path_opened_at)
SELECT user_id, account_id, 'own:sub-' || substr(user_id, 4), email, 'ACTIVE', CASE WHEN verified THEN now() END, now()
FROM fixture_people;

-- Воспроизводим происхождение выдачи владельца. Подписанная разблокировка
-- сверяет кортеж уровня выдачи с материализованным фактом `owner`.
INSERT INTO kaname.access_bindings
    (id, subject_type, subject_id, role_id, resource_type, resource_id, scope, deletion_protection, granted_by_user_id)
SELECT owner_binding_id, 'user', user_id, 'rol' || substr(md5('owner'), 1, 17),
       'account', account_id, 2, true, user_id
FROM fixture_people;

INSERT INTO kaname.access_binding_subjects (binding_id, subject_type, subject_id, ordinal, resource_type, resource_id)
SELECT owner_binding_id, 'user', user_id, 0, 'account', account_id FROM fixture_people;

INSERT INTO kaname.access_binding_emitted_tuples (binding_id, fga_user, relation, object, source)
SELECT p.owner_binding_id, tuple.speaker, tuple.relation, tuple.object, 'binding'
FROM fixture_people p
CROSS JOIN LATERAL (VALUES
    ('user:' || p.user_id, 'owner', 'account:' || p.account_id),
    ('account:' || p.account_id, 'account', 'iam_access_binding:' || p.owner_binding_id)
) AS tuple(speaker, relation, object);

-- Журнал материализует факты штатным триггером, без записи в relation_fact.
INSERT INTO kaname.fga_outbox (event_type, payload)
SELECT 'fga.tuple.write', jsonb_build_object('user', tuple.speaker, 'relation', tuple.relation, 'object', tuple.object)
FROM fixture_people p
CROSS JOIN LATERAL (VALUES
    ('user:' || p.user_id, 'subject', 'iam_user:' || p.user_id),
    ('account:' || p.account_id, 'account', 'iam_user:' || p.user_id),
    ('cluster:cluster_root', 'cluster', 'account:' || p.account_id)
) AS tuple(speaker, relation, object)
UNION ALL
SELECT 'fga.tuple.write', jsonb_build_object('user', t.fga_user, 'relation', t.relation, 'object', t.object)
FROM fixture_people p JOIN kaname.access_binding_emitted_tuples t ON t.binding_id = p.owner_binding_id;

INSERT INTO kaname.user_ceremony_handles (user_id, handle)
SELECT user_id, decode(handle, 'hex') FROM fixture_people WHERE key_id IS NOT NULL;

INSERT INTO kaname.user_access_keys (id, user_id, credential_id, public_key, algorithm, user_handle, name, discoverability)
SELECT key_id, user_id, decode(credential_id, 'hex'), decode(public_key, 'hex'),
       -257, decode(handle, 'hex'), 'stand-bootstrap', 'discoverable'
FROM fixture_people WHERE key_id IS NOT NULL;
COMMIT;
